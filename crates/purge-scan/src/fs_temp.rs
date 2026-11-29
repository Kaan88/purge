//! Scanner FS-TEMP (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-FS): the scratch files and folders the
//! app's uninstaller left in the interactive user's `%TEMP%`.
//!
//! # What is looked at
//!
//! The interactive user's `%LOCALAPPDATA%\Temp`, listed once; only its direct entries are looked at,
//! never the Temp folder itself (a known folder the guard protects). An entry is offered only when all
//! of these hold:
//!
//! - **Installer pattern.** Its name is the scratch name of an installer engine ([`installer_pattern`]):
//!   Inno Setup's `is-<id>.tmp` (optionally `is-<id>-<word>.tmp`) and its uninstaller's `iu-<id>.tmp`,
//!   NSIS's `~nsu<id>.tmp` and `ns<id>.tmp`, Windows Installer's `MSI<hex>.LOG` and `MSI<hex>.tmp`;
//!   `<id>` is letters and digits only. App-named files (`vscode-inno-updater-*.log`) and the bare
//!   `GetTempFileName` names (`tem5A6A.tmp`) are not patterns: nothing in them says "installer".
//! - **Uninstall window.** The uninstaller ran ([`TimeWindow::t_start`](purge_model::TimeWindow) and
//!   `t_end` are both recorded), the entry was created within `[t_start, t_end]`, and nothing in it was
//!   created or written after `t_end`. A forced scan (no uninstaller ran) therefore offers nothing.
//! - **Not locked.** The process list can be read and no running process's image is the entry or lies
//!   in it; the entry and everything in it can be listed, and every file in it opens for reading (a
//!   refused open, e.g. a sharing violation, counts as locked); no reparse point is in it; it is not
//!   itself a reparse point. The executor's move fails on a file that is still open in any case.
//! - **Small.** At most [`MAX_FILES`] files, read completely within the scan's limits.
//!
//! # What a candidate says
//!
//! `Target::Path`, `Action::Quarantine`, `Category::Cache`. Evidence: `UninstallerArtifact` (the
//! uninstaller's own scratch) and `TimeWindow`, the first lowered to Tier B: who else ran an installer
//! in the same minutes is not known. With FS-TEMP in `UNVALIDATED_SCANNERS` every candidate is at most
//! Likely and **never ticked**.
//!
//! # Reads
//!
//! One `processes()`, one `list_dir()` of Temp, and per matching entry in the window a bounded walk of
//! it (`list_dir()` per folder), one `metadata()` and one zero-byte `read_bytes()` per file (an open, no
//! data read).
//!
//! # Missing data
//!
//! A Temp folder that cannot be listed, or a process list that cannot be read, makes no candidate and
//! one scan warning.

use purge_guard::prefix;
use purge_model::{Action, Candidate, Category, FileTime, Target};
use purge_source::types::{DirEntry, FileMeta, SourceError};

use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::{Places, emit, is_plain_dir, join, list, measure, sized};
use crate::fs_prefetch::{canonical, listing, same_canonical};

/// The scanner's catalog id.
pub const ID: &str = "FS-TEMP";

/// The most files one offered scratch item may hold.
pub const MAX_FILES: u32 = 256;

/// The locations the scanner reads.
const ROOTS: &[RootSpec] = &[RootSpec::fs(r"%LOCALAPPDATA%\Temp", None)];

/// The FS-TEMP scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsTemp;

impl Scanner for FsTemp {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        let window = &ctx.fp.window;
        let (Some(start), Some(end)) = (window.t_start, window.t_end) else {
            return Vec::new();
        };
        if start > end {
            return Vec::new();
        }
        let Some(temp) = Places::of(ctx)
            .local
            .and_then(|local| canonical(ctx, &join(&local, "Temp")))
        else {
            return Vec::new();
        };
        let Some(entries) = listing(ctx, ID, &temp) else {
            return Vec::new();
        };
        let mut matching = entries
            .iter()
            .filter(|e| installer_pattern(&e.name).is_some())
            .filter(|e| created_within(&e.meta, start, end))
            .peekable();
        if matching.peek().is_none() {
            return Vec::new();
        }
        // Who runs what: without the process list nothing can be shown to be unlocked.
        let images: Vec<String> = match ctx.sys.processes() {
            Ok(list) => list.into_iter().filter_map(|p| p.path).collect(),
            Err(e) => {
                ctx.ext.warn(
                    ID,
                    format!("the process list was not read ({e}); nothing in {temp} is offered"),
                );
                return Vec::new();
            }
        };
        let mut out = Vec::new();
        for entry in matching {
            if let Some(c) = scratch_candidate(ctx, &temp, entry, &images, end) {
                emit(&mut out, c);
            }
        }
        out
    }
}

/// The engine whose scratch name `name` is (`"inno"`, `"nsis"`, `"msi"`), or `None`.
pub fn installer_pattern(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    let id = |s: &str, min: usize, max: usize| {
        (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
    };
    if let Some(stem) = lower.strip_suffix(".tmp") {
        if let Some(rest) = stem.strip_prefix("is-") {
            let (body, word) = rest.split_once('-').unwrap_or((rest, "x"));
            if id(body, 4, 24) && word.len() <= 16 && id(word, 1, 16) {
                return Some("inno");
            }
            return None;
        }
        if let Some(rest) = stem.strip_prefix("iu-") {
            return id(rest, 4, 24).then_some("inno");
        }
        if let Some(rest) = stem.strip_prefix("~nsu") {
            return id(rest, 1, 8).then_some("nsis");
        }
        if let Some(rest) = stem.strip_prefix("ns") {
            return id(rest, 3, 8).then_some("nsis");
        }
        if let Some(rest) = stem.strip_prefix("msi") {
            return (id(rest, 1, 8) && rest.bytes().all(|b| b.is_ascii_hexdigit()))
                .then_some("msi");
        }
        return None;
    }
    if let Some(stem) = lower.strip_suffix(".log")
        && let Some(rest) = stem.strip_prefix("msi")
    {
        return (id(rest, 1, 8) && rest.bytes().all(|b| b.is_ascii_hexdigit())).then_some("msi");
    }
    None
}

/// Whether the entry was created within `[start, end]` and last written no later than `end`. An entry
/// without a creation time is not.
fn created_within(meta: &FileMeta, start: FileTime, end: FileTime) -> bool {
    let Some(created) = meta.times.created else {
        return false;
    };
    created >= start && created <= end && meta.times.modified.is_none_or(|m| m <= end)
}

/// The candidate for one scratch entry of Temp, or `None` when it is locked, too large, holds a link or
/// anything written after the uninstall.
fn scratch_candidate<'c>(
    ctx: &'c ScanCtx<'c>,
    temp: &str,
    entry: &DirEntry,
    images: &[String],
    end: FileTime,
) -> Option<crate::framework::CandidateBuilder<'c>> {
    if entry.meta.is_reparse_point() {
        return None;
    }
    let path = same_canonical(ctx, &join(temp, &entry.name))?;
    // A running program from it.
    if images
        .iter()
        .any(|image| prefix::is_same_or_inside(image, &path))
    {
        return None;
    }
    // The entry itself must still read as what the listing said.
    let meta = ctx.fs.metadata(&path).ok()?;
    if meta.is_reparse_point() || meta.is_dir() != entry.meta.is_dir() {
        return None;
    }
    let readable = if is_plain_dir(&meta) {
        every_file_readable(ctx, &path)
    } else {
        opens(ctx, &path)
    };
    if !readable {
        return None;
    }
    let measured = measure(ctx, &path, &meta);
    if !measured.complete || measured.modified_after > 0 || measured.files > MAX_FILES {
        return None;
    }
    let mut b = ctx.candidate(
        ID,
        Target::Path { path },
        Action::Quarantine,
        Category::Cache,
    );
    b.uninstaller_artifact(&format!(
        "temp:{}",
        installer_pattern(&entry.name).unwrap_or("installer")
    ));
    b.cap_at_tier_b("an installer's scratch name made while the uninstaller ran; the time is all");
    if let Some(created) = meta.times.created.filter(|c| *c <= end) {
        b.time_window(created);
    }
    sized(&mut b, &measured);
    b.common_blockers();
    Some(b)
}

/// Whether the file opens for reading (nothing is read): one that another program holds open without
/// letting others read it refuses. A source that has no file contents at all (a rig snapshot, a
/// fixture: `NotCaptured`; the live source never answers so) cannot tell, and the item passes; the
/// executor's move of a file still open fails in any case.
fn opens(ctx: &ScanCtx<'_>, path: &str) -> bool {
    matches!(
        ctx.fs.read_bytes(path, 0),
        Ok(_) | Err(SourceError::NotCaptured)
    )
}

/// Whether every entry below `dir` can be read (a refused read is a file in use or not ours to judge)
/// and none is a reparse point. Bounded by the scan's limits; hitting one is "no".
fn every_file_readable(ctx: &ScanCtx<'_>, dir: &str) -> bool {
    let mut stack = vec![(dir.to_owned(), 0u32)];
    let mut visited = 0usize;
    while let Some((at, depth)) = stack.pop() {
        let Some(entries) = list(ctx, &at) else {
            return false;
        };
        for e in entries {
            visited += 1;
            if visited > ctx.limits.max_walk_entries || e.meta.is_reparse_point() {
                return false;
            }
            let child = join(&at, &e.name);
            if ctx.fs.metadata(&child).is_err() || (!e.meta.is_dir() && !opens(ctx, &child)) {
                return false;
            }
            if e.meta.is_dir() {
                if depth + 1 >= ctx.limits.max_depth {
                    return false;
                }
                stack.push((child, depth + 1));
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
    }

    #[test]
    fn installer_patterns() {
        for (name, engine) in [
            ("is-TU8SYANY8F.tmp", "inno"),
            ("is-TU8SYANY8F-uninstall.tmp", "inno"),
            ("iu-14D2N.tmp", "inno"),
            ("~nsuA.tmp", "nsis"),
            ("~nsu1.tmp", "nsis"),
            ("nsa1B2C.tmp", "nsis"),
            ("MSI1a2b3.LOG", "msi"),
            ("MSI5F2A.tmp", "msi"),
        ] {
            assert_eq!(installer_pattern(name), Some(engine), "{name}");
        }
        for name in [
            "tem5A6A.tmp",
            "vscode-inno-updater-1794413062.log",
            "vscode-stable-system-x64",
            "is-.tmp",
            "is-abc.tmp",
            "is-ABCD-.tmp",
            "is-ABCD-a-b.tmp",
            "is-AB..CD.tmp",
            "is-ABCD.tmp.exe",
            "iu-ABC.tmp",
            "~nsu.tmp",
            "ns.tmp",
            "nsab.tmp",
            "MSIxyz.LOG",
            "MSI.LOG",
            "notes.txt",
            "2b3e1db9-43ea-48fa-ac1f-48512895ea3c.zip",
            "",
        ] {
            assert_eq!(installer_pattern(name), None, "{name}");
        }
    }
}
