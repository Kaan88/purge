//! Scanner FS-PREFETCH (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-FS): the Prefetch traces Windows keeps
//! for the removed app's programs.
//!
//! # What is looked at
//!
//! `%WINDIR%\Prefetch`, listed once, by name only. A trace is a plain file named `<EXE>-<8 hex>.pf`
//! (the shape the guard's single Prefetch exemption accepts, §5.10); `<EXE>` must be, ignoring case and
//! whole, the file name of one of the app's exes that passes the unique-name rule ([`unique_exes`]).
//! Windows cuts long program names short in a trace's name; such a trace is not matched (a miss, never
//! a wrong match).
//!
//! The unique-name rule (shared with FS-DOTFILES and FS-DANGLINGLINKS) keeps an exe name only when
//!
//! - it is an `.exe` of the fingerprint's exe set whose recorded path is a clean absolute path the
//!   guard canonicalises;
//! - its stem is not generic (`setup`, `update`, `unins000`, the KB's generic tokens:
//!   [`reg_diag::generic_stem`](crate::reg_diag::generic_stem)) and it is not one of the app's
//!   recorded uninstallers;
//! - no other installed program has an exe of that stem (their records, MSI file rows, services, tasks,
//!   firewall rules: [`reg_diag::stem_of_other_app`](crate::reg_diag::stem_of_other_app)) and no
//!   `App Paths` entry of that name registers another program;
//! - Windows has no program of that name: `%WINDIR%`, `System32` and `SysWOW64` are each proven not to
//!   hold it ([`ExistsState::Absent`]; "cannot tell" counts as "has it").
//!
//! # What a candidate says
//!
//! `Target::Path` (the one trace file), `Action::Quarantine`, `Category::Privacy`. Never the Prefetch
//! folder, never any other file in it (`Layout.ini`, the `Ag*.db` databases). The evidence is the
//! name and nothing else: `ChainedRef` to the exe, recorded with Value scope (it is about the name the
//! trace carries, not about who wrote the file, so it can never support Safe on a path) and lowered to
//! Tier B. FS-PREFETCH is in `UNVALIDATED_SCANNERS` as well: at most Likely, never ticked.
//!
//! A trace written after the uninstall ended (`t_end`) is not offered: a program of that name ran
//! after the app was gone.
//!
//! # Reads
//!
//! One `list_dir()` of `Prefetch`; per exe name of the app up to three `exists()` and the `App Paths`
//! listings (registry, read once). No file is opened.
//!
//! # Missing data
//!
//! A Prefetch folder that cannot be listed (access denied, not captured, too many entries) makes no
//! candidate and one scan warning; "not there" is no warning.

use purge_guard::canon::canon_path;
use purge_guard::prefix;
use purge_model::{
    Action, AnchorKind, AnchorRef, Candidate, Category, Evidence, Facts, Scope, Target, Tier,
};
use purge_source::types::SourceError;

use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner, anchor_trust};
use crate::fs_installdir::{clean_path, emit, has_extension, join, stem};
use crate::reg_diag::{AppPaths, generic_stem, stem_of_other_app};

/// The scanner's catalog id.
pub const ID: &str = "FS-PREFETCH";

/// The Prefetch folder below `%WINDIR%`.
pub const PREFETCH_DIR: &str = "Prefetch";

/// The locations the scanner reads.
const ROOTS: &[RootSpec] = &[RootSpec::fs(r"%WINDIR%\Prefetch", Some(1))];

/// The FS-PREFETCH scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsPrefetch;

impl Scanner for FsPrefetch {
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
        let Some(dir) = canonical(ctx, &join(&ctx.guard.windir, PREFETCH_DIR)) else {
            return Vec::new();
        };
        let Some(entries) = listing(ctx, ID, &dir) else {
            return Vec::new();
        };
        let t_end = ctx.fp.window.t_end;
        let mut out = Vec::new();
        for entry in &entries {
            if entry.meta.is_dir() || entry.meta.is_reparse_point() {
                continue;
            }
            let Some(exe_part) = trace_exe(&entry.name) else {
                continue;
            };
            let Some(exe) = exes.iter().find(|e| prefix::eq_ci(&e.name, exe_part)) else {
                continue;
            };
            // Written after the uninstall ended: a program of that name ran after the app was gone.
            let after = |t: Option<purge_model::FileTime>| matches!((t, t_end), (Some(t), Some(end)) if t > end);
            if after(entry.meta.times.modified) || after(entry.meta.times.created) {
                continue;
            }
            // A name the guard would read as another path (a trailing dot, a device name) is not
            // offered.
            let Some(path) = same_canonical(ctx, &join(&dir, &entry.name)) else {
                continue;
            };
            let mut b = ctx.candidate(
                ID,
                Target::Path { path },
                Action::Quarantine,
                Category::Privacy,
            );
            b.evidence_also(name_evidence(ctx, exe, "prefetch", &entry.name));
            b.cap_at_tier_b("a Prefetch trace is the app's by the exe name it carries only");
            b.path_metadata(&entry.meta).size_bytes(entry.meta.size);
            b.common_blockers();
            emit(&mut out, b);
        }
        out
    }
}

/// The exe name of a single trace (`CODE.EXE` of `CODE.EXE-A5B0DA71.pf`): the guard's shape, an exe
/// name, `-`, eight hex digits, `.pf`. `None` for every other name.
pub fn trace_exe(name: &str) -> Option<&str> {
    let cut = name.len().checked_sub(3)?;
    if !name.is_char_boundary(cut) || !name[cut..].eq_ignore_ascii_case(".pf") {
        return None;
    }
    let (exe, hash) = name[..cut].rsplit_once('-')?;
    (!exe.is_empty() && hash.len() == 8 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(exe)
}

// ---------------------------------------------------------------------------------------------------------
// Shared by the M4 file scanners that attribute by exe name
// ---------------------------------------------------------------------------------------------------------

/// One exe of the app whose name only the app has ([`unique_exes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UniqueExe {
    /// The file name as recorded (`AppMain.exe`).
    pub(crate) name: String,
    /// The file name without `.exe`.
    pub(crate) stem: String,
    /// The recorded path of the exe.
    pub(crate) path: String,
}

/// The exes of the app whose file name no other program has (see the module docs): each name once, in
/// the order of the fingerprint. `scanner` is the id scan warnings are given under.
pub(crate) fn unique_exes(ctx: &ScanCtx<'_>, scanner: &'static str) -> Vec<UniqueExe> {
    let fp = ctx.fp;
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    let mut app_paths = AppPaths::new(scanner);
    for exe in &fp.exes {
        let Some(path) = clean_path(&exe.path).and_then(|p| canonical(ctx, &p)) else {
            continue;
        };
        let Some(name) = prefix::leaf(&path) else {
            continue;
        };
        if !has_extension(name, &["exe"]) || !plain_name(name) {
            continue;
        }
        let folded = prefix::fold(name);
        if seen.contains(&folded) {
            continue;
        }
        seen.push(folded);
        let stem_text = stem(name);
        let uninstaller = fp.uninstallers.iter().any(|u| prefix::is_same(u, &path));
        if generic_stem(stem_text)
            || uninstaller
            || stem_of_other_app(ctx, stem_text)
            || windows_has(ctx, name)
            || app_paths.foreign(ctx, stem_text)
        {
            continue;
        }
        out.push(UniqueExe {
            name: name.to_owned(),
            stem: stem_text.to_owned(),
            path: exe.path.clone(),
        });
    }
    out
}

/// Whether a file name is one the guard would accept as a path segment and short enough to be a real
/// one: printable, no separator or wildcard, no trailing dot or blank, at most 255 characters.
pub(crate) fn plain_name(name: &str) -> bool {
    const FORBIDDEN: &[char] = &['\\', '/', ':', '*', '?', '"', '<', '>', '|'];
    !name.is_empty()
        && name.chars().count() <= 255
        && !name
            .chars()
            .any(|c| c.is_control() || FORBIDDEN.contains(&c))
        && !name.ends_with(['.', ' '])
        && !name.bytes().all(|b| b == b'.')
}

/// Whether Windows has a program of this file name: `%WINDIR%`, `System32` or `SysWOW64` holds it, or
/// one of them cannot be told not to.
fn windows_has(ctx: &ScanCtx<'_>, name: &str) -> bool {
    let windir = ctx.guard.windir.trim();
    if windir.is_empty() {
        return true;
    }
    [
        windir.to_owned(),
        join(windir, "System32"),
        join(windir, "SysWOW64"),
    ]
    .iter()
    .any(|dir| !ctx.fs.exists(&join(dir, name)).is_absent())
}

/// The guard's canonical form of a drive path, when it has one without long-name resolution.
pub(crate) fn canonical(ctx: &ScanCtx<'_>, path: &str) -> Option<String> {
    canon_path(path, ctx.guard, None)
        .ok()
        .filter(|c| !c.needs_long_name)
        .map(|c| c.path)
}

/// `path` in the guard's canonical form, when it has one that names the same place (the guard read
/// no segment of it differently); `None` otherwise.
pub(crate) fn same_canonical(ctx: &ScanCtx<'_>, path: &str) -> Option<String> {
    canonical(ctx, path).filter(|canon| prefix::is_same(canon, path))
}

/// The entries of `dir`, or `None` (with a scan warning unless it is simply not there) when it cannot
/// be listed in full.
pub(crate) fn listing(
    ctx: &ScanCtx<'_>,
    scanner: &str,
    dir: &str,
) -> Option<Vec<purge_source::types::DirEntry>> {
    match ctx.fs.list_dir(dir) {
        Ok(entries) if entries.len() <= ctx.limits.max_dir_entries => Some(entries),
        Ok(_) => {
            ctx.ext.warn(
                scanner,
                format!(
                    "{dir}: more than {} entries; nothing is offered from it",
                    ctx.limits.max_dir_entries
                ),
            );
            None
        }
        Err(SourceError::NotFound) => None,
        Err(e) => {
            ctx.ext.warn(
                scanner,
                format!("{dir}: not read ({e}); nothing is offered from it"),
            );
            None
        }
    }
}

/// The evidence of an item that carries the name of `exe`: `ChainedRef` to the exe at the exe's tier
/// (A), recorded with Value scope because it is about the name, not about the item, so it never
/// supports Safe on a path. The caller lowers it to Tier B.
pub(crate) fn name_evidence(
    ctx: &ScanCtx<'_>,
    exe: &UniqueExe,
    what: &str,
    name: &str,
) -> Option<Evidence> {
    let trust = anchor_trust(
        ctx.fp,
        &AnchorRef {
            kind: AnchorKind::Exe,
            text: exe.path.clone(),
        },
    );
    Evidence::chained(Tier::A, Scope::Value, trust, format!("{what}:{}", exe.name)).map(|e| {
        e.with_detail(
            Facts::new()
                .with("anchor", exe.path.clone())
                .with("name", name),
        )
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
    fn only_single_traces_have_an_exe() {
        assert_eq!(trace_exe("CODE.EXE-A5B0DA71.pf"), Some("CODE.EXE"));
        assert_eq!(
            trace_exe("notepad++.exe-0c41ac7a.PF"),
            Some("notepad++.exe")
        );
        assert_eq!(
            trace_exe("CYGWIN-CONSOLE-HELPER.EXE-D6E999A9.pf"),
            Some("CYGWIN-CONSOLE-HELPER.EXE")
        );
        for bad in [
            "Layout.ini",
            "AgAppLaunch.db",
            "PfPre_1.mkd",
            "CODE.EXE.pf",
            "CODE.EXE-A5B0DA7.pf",
            "CODE.EXE-A5B0DA711.pf",
            "CODE.EXE-A5B0DA7G.pf",
            "-A5B0DA71.pf",
            "CODE.EXE-A5B0DA71.pf.bak",
            ".pf",
            "",
        ] {
            assert_eq!(trace_exe(bad), None, "{bad}");
        }
    }

    #[test]
    fn plain_names() {
        assert!(plain_name("app.exe"));
        assert!(plain_name(".vscode"));
        for bad in ["", "..", ".", "a\\b", "a:b", "a.", "a ", "a\u{1}b", "a*"] {
            assert!(!plain_name(bad), "{bad:?}");
        }
        assert!(!plain_name(&"a".repeat(256)));
    }
}
