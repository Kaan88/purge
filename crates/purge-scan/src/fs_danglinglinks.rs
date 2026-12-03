//! Scanner FS-DANGLINGLINKS (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-FS): symbolic links and
//! junctions named after the removed app's programs, left in the folders on `PATH` and in WinGet's
//! `Links` folders. **Report-only in M4** (M4_PLAN §7 question 3, I7): deleting a link is a new
//! executor operation without its VM round-trip gate.
//!
//! # What is looked at
//!
//! - the interactive user's `%LOCALAPPDATA%\Microsoft\WinGet\Links` and each Program Files'
//!   `WinGet\Links`;
//! - every folder on the user's and the machine's `PATH` that is a clean absolute path the guard
//!   canonicalises and lies inside the user's profile, a Program Files folder or `%ProgramData%`
//!   (never `%WINDIR%`, never `%LOCALAPPDATA%\Microsoft\WindowsApps`, whose entries are Windows'
//!   app-execution aliases).
//!
//! Each folder is listed once (the listing itself refuses a folder that is a reparse point). An entry is
//! looked at when it is a symbolic link or a junction (its reparse tag) and its name equals, ignoring
//! case and whole, the file name of one of the app's exes that passes the unique-name rule
//! (`fs_prefetch::unique_exes`).
//!
//! # A link is never followed
//!
//! The scanner reads the link's own listing entry and nothing else: it never lists, opens, reads or
//! asks the existence of the link's path or its target (the sources have no call that reads a reparse
//! target, and none is added in M4). So it cannot prove the link dangles; it reports a link named like
//! the app's program, for the user to look at. (`ScanCtx::run` reads the link's own identity with
//! `metadata()`, which opens the link itself, never its target.)
//!
//! # What a candidate says
//!
//! `Target::Path` (the link), **`Action::ReportOnly`**, `Category::AppFiles`. Evidence: the name
//! (`ChainedRef` to the exe, Value scope, Tier B, as FS-PREFETCH). Never in a plan.

use purge_guard::prefix;
use purge_model::{Action, Candidate, Category, Target};

use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::{Places, clean_path, emit, expand_env, join};
use crate::fs_prefetch::{
    canonical, listing, name_evidence, plain_name, same_canonical, unique_exes,
};

/// The scanner's catalog id.
pub const ID: &str = "FS-DANGLINGLINKS";

/// `IO_REPARSE_TAG_SYMLINK`.
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// `IO_REPARSE_TAG_MOUNT_POINT` (a junction).
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

/// The WinGet links folder below `%LOCALAPPDATA%` and below a Program Files folder.
pub const USER_LINKS: &str = r"Microsoft\WinGet\Links";
/// See [`USER_LINKS`].
pub const MACHINE_LINKS: &str = r"WinGet\Links";

/// The locations the scanner reads: the two WinGet folders, and the `PATH` folders it accepts.
const ROOTS: &[RootSpec] = &[
    RootSpec::fs(r"%LOCALAPPDATA%\Microsoft\WinGet\Links", Some(1)),
    RootSpec::fs(r"%ProgramFiles%\WinGet\Links", Some(1)),
    RootSpec::fs(r"%USERPROFILE%", None),
    RootSpec::fs(r"%ProgramFiles%", None),
    RootSpec::fs(r"%ProgramData%", None),
];

/// The FS-DANGLINGLINKS scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsDanglingLinks;

impl Scanner for FsDanglingLinks {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        let exes = unique_exes(ctx, ID);
        if exes.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for dir in link_folders(ctx) {
            let Some(entries) = listing(ctx, ID, &dir) else {
                continue;
            };
            for entry in &entries {
                if !is_link(entry.meta.reparse_tag) || !plain_name(&entry.name) {
                    continue;
                }
                let Some(exe) = exes.iter().find(|e| prefix::eq_ci(&e.name, &entry.name)) else {
                    continue;
                };
                let Some(path) = same_canonical(ctx, &join(&dir, &entry.name)) else {
                    continue;
                };
                let mut b = ctx.candidate(
                    ID,
                    Target::Path { path },
                    Action::ReportOnly,
                    Category::AppFiles,
                );
                b.path_metadata(&entry.meta);
                b.evidence_also(name_evidence(ctx, exe, "link", &entry.name));
                b.cap_at_tier_b("a link is the app's by the exe name it carries only");
                b.common_blockers();
                emit(&mut out, b);
            }
        }
        out
    }
}

/// Whether a reparse tag is a symbolic link's or a junction's.
pub fn is_link(tag: u32) -> bool {
    tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT
}

/// The folders to list, canonical, each once: the WinGet links folders, then the accepted `PATH`
/// folders.
fn link_folders(ctx: &ScanCtx<'_>) -> Vec<String> {
    let places = Places::of(ctx);
    let mut bases: Vec<String> = Vec::new();
    bases.extend(places.profile.iter().filter_map(|p| canonical(ctx, p)));
    bases.extend(
        places
            .program_files
            .iter()
            .filter_map(|p| canonical(ctx, p)),
    );
    bases.extend(places.program_data.iter().filter_map(|p| canonical(ctx, p)));
    let windows_apps = places
        .local
        .as_deref()
        .and_then(|l| canonical(ctx, &join(l, r"Microsoft\WindowsApps")));
    let windir = canonical(ctx, &ctx.guard.windir);

    let mut out: Vec<String> = Vec::new();
    let mut add = |dir: Option<String>| {
        if let Some(dir) = dir
            && !out.iter().any(|d| prefix::is_same(d, &dir))
        {
            out.push(dir);
        }
    };
    add(places
        .local
        .as_deref()
        .and_then(|l| canonical(ctx, &join(l, USER_LINKS))));
    for pf in &places.program_files {
        add(canonical(ctx, &join(pf, MACHINE_LINKS)));
    }
    let machine_path = ctx
        .sys
        .machine_env()
        .ok()
        .and_then(|env| env.get("PATH").cloned());
    let user_path = ctx.env.get("PATH").cloned();
    for value in [user_path, machine_path].into_iter().flatten() {
        for part in value.split(';') {
            let Some(dir) = clean_path(&expand_env(part, ctx.env)).and_then(|p| canonical(ctx, &p))
            else {
                continue;
            };
            let accepted = bases.iter().any(|b| prefix::is_same_or_inside(&dir, b))
                && !windir
                    .as_deref()
                    .is_some_and(|w| prefix::is_same_or_inside(&dir, w))
                && !windows_apps
                    .as_deref()
                    .is_some_and(|w| prefix::is_same_or_inside(&dir, w));
            if accepted {
                add(Some(dir));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
    }

    #[test]
    fn only_symlinks_and_junctions_are_links() {
        assert!(is_link(IO_REPARSE_TAG_SYMLINK));
        assert!(is_link(IO_REPARSE_TAG_MOUNT_POINT));
        // App-execution alias, cloud placeholder, dedup, none.
        for tag in [0x8000_001B, 0x9000_001A, 0x8000_0013, 0] {
            assert!(!is_link(tag), "{tag:#x}");
        }
    }
}
