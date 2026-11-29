//! Scanner FS-DOTFILES (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-FS): the dot-folders and dotfiles the
//! removed app left in the interactive user's profile root (`%USERPROFILE%\.<app>`, `.python_history`).
//!
//! # What is looked at
//!
//! The interactive user's profile folder, listed once; only its direct entries whose name starts with
//! a dot. An entry is the app's when its name equals, ignoring case and whole,
//!
//! - **by exe-set name:** `.` followed by the stem of one of the app's exes that passes the unique-name
//!   rule (`fs_prefetch::unique_exes`: not generic, not an uninstaller, no other program of that name,
//!   not a Windows program), e.g. `.appmain` for `AppMain.exe`; or
//! - **by a rule:** a [`DotRule`] whose exe is such an exe of the app names it (`.vscode` for
//!   `Code.exe`, `.python_history` for `python.exe`). The built-in rules are [`RULES`]; a test can
//!   hand the scanner its own ([`FsDotfiles::with_rules`]).
//!
//! # What is never offered
//!
//! - **The secrets stores of §5.10** ([`SECRET_DOTFILES`]: `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`,
//!   `.docker`, `.gitconfig`, `.git-credentials`, `.npmrc`, `.pypirc`, `.netrc`), whatever matched
//!   them: an exe called `ssh.exe` or a rule naming `.ssh` gives nothing. The guard denies them too
//!   (`fs.dotfiles`); the scanner does not rely on that.
//! - **Shared folders** ([`SHARED_DOTFILES`]: `.config`, `.local`, `.cache`, `.git`, toolchain homes):
//!   many programs' data, never one program's, so never offered whole.
//! - A reparse point (never followed or listed), a name the guard would read as another path (a
//!   trailing dot or blank), and a folder that cannot be measured completely.
//!
//! # What a candidate says
//!
//! `Target::Path`, `Action::Quarantine`, **always `Category::UserData`** with the `UserData` blocker:
//! a dot-folder holds the user's settings, history or extensions, so it is never preselected (I8). The
//! evidence is the name: `ChainedRef` to the exe, with Value scope and lowered to Tier B (as
//! FS-PREFETCH). With FS-DOTFILES in `UNVALIDATED_SCANNERS` it is at most Likely and never ticked.
//!
//! # Reads
//!
//! One `list_dir()` of the profile; per matching folder a bounded walk (`list_dir()` per folder).
//! The unique-name rule reads `exists()` and the `App Paths` listings (FS-PREFETCH).

use purge_guard::prefix;
use purge_model::{Action, Blocker, Candidate, Category, Target};

use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::{Places, emit, join, measure, sized};
use crate::fs_prefetch::{
    UniqueExe, canonical, listing, name_evidence, plain_name, same_canonical, unique_exes,
};

/// The scanner's catalog id.
pub const ID: &str = "FS-DOTFILES";

/// The dotfiles of a profile that hold keys and tokens (§5.10, the guard's `fs.dotfiles` rules).
/// FS-DOTFILES never names one, by any match.
pub const SECRET_DOTFILES: [&str; 11] = [
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".gitconfig",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".netrc",
];

/// Dot-folders that hold many programs' data (the XDG folders, a home-directory repository, toolchain
/// homes): never one app's leftover.
pub const SHARED_DOTFILES: [&str; 12] = [
    ".config",
    ".local",
    ".cache",
    ".git",
    ".dotnet",
    ".nuget",
    ".templateengine",
    ".cargo",
    ".rustup",
    ".m2",
    ".gradle",
    ".vs",
];

/// A rule: the program `exe` (a file name) keeps `names` in the profile root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DotRule {
    /// The exe file name, e.g. `Code.exe`.
    pub exe: &'static str,
    /// The dotfile or dot-folder names it keeps.
    pub names: &'static [&'static str],
}

/// The built-in rules: the depth-1 dotfiles of §5.6 and the dot-folders of programs whose name differs
/// from their exe's.
pub const RULES: &[DotRule] = &[
    DotRule {
        exe: "Code.exe",
        names: &[".vscode"],
    },
    DotRule {
        exe: "Code - Insiders.exe",
        names: &[".vscode-insiders"],
    },
    DotRule {
        exe: "python.exe",
        names: &[".python_history"],
    },
    DotRule {
        exe: "node.exe",
        names: &[".node_repl_history"],
    },
    DotRule {
        exe: "less.exe",
        names: &[".lesshst"],
    },
    DotRule {
        exe: "vim.exe",
        names: &[".viminfo"],
    },
    DotRule {
        exe: "gvim.exe",
        names: &[".viminfo"],
    },
];

/// The locations the scanner reads.
const ROOTS: &[RootSpec] = &[RootSpec::fs(r"%USERPROFILE%", None)];

/// The FS-DOTFILES scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsDotfiles {
    rules: &'static [DotRule],
}

impl Default for FsDotfiles {
    fn default() -> Self {
        Self { rules: RULES }
    }
}

impl FsDotfiles {
    /// The scanner with `rules` instead of [`RULES`].
    pub fn with_rules(rules: &'static [DotRule]) -> Self {
        Self { rules }
    }
}

/// Whether a dot-name is one FS-DOTFILES never offers: a secrets store or a shared folder (compared
/// ignoring case, and ignoring trailing dots and blanks, which Win32 drops).
pub fn never_offered(name: &str) -> bool {
    let name = name.trim_end_matches(['.', ' ']);
    SECRET_DOTFILES
        .iter()
        .chain(SHARED_DOTFILES.iter())
        .any(|n| prefix::eq_ci(n, name))
}

impl Scanner for FsDotfiles {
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
        let wanted = wanted_names(&exes, self.rules);
        let Some(profile) = Places::of(ctx).profile.and_then(|p| canonical(ctx, &p)) else {
            return Vec::new();
        };
        let Some(entries) = listing(ctx, ID, &profile) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in &entries {
            let name = entry.name.as_str();
            if !name.starts_with('.')
                || name.len() < 2
                || !plain_name(name)
                || never_offered(name)
                || entry.meta.is_reparse_point()
            {
                continue;
            }
            let Some((exe, how)) = wanted
                .iter()
                .find(|(n, _, _)| prefix::eq_ci(n, name))
                .map(|(_, exe, how)| (*exe, *how))
            else {
                continue;
            };
            let Some(path) = same_canonical(ctx, &join(&profile, name)) else {
                continue;
            };
            let Ok(meta) = ctx.fs.metadata(&path) else {
                continue;
            };
            if meta.is_reparse_point() {
                continue;
            }
            let measured = measure(ctx, &path, &meta);
            let mut b = ctx.candidate(
                ID,
                Target::Path { path },
                Action::Quarantine,
                Category::UserData,
            );
            b.evidence_also(name_evidence(ctx, exe, how, name));
            b.cap_at_tier_b("a dotfile is the app's by its name only");
            b.blocker(Blocker::UserData);
            sized(&mut b, &measured);
            b.common_blockers();
            emit(&mut out, b);
        }
        out
    }
}

/// The dot-names the app's unique exes give: `(name, exe, how)` with `how` `"dotfile:exe"` for the
/// exe-set name and `"dotfile:rule"` for a rule. Names FS-DOTFILES never offers are left out here
/// already.
fn wanted_names<'e>(
    exes: &'e [UniqueExe],
    rules: &[DotRule],
) -> Vec<(String, &'e UniqueExe, &'static str)> {
    let mut out: Vec<(String, &UniqueExe, &'static str)> = Vec::new();
    let mut add = |name: String, exe: &'e UniqueExe, how: &'static str| {
        if name.len() > 1
            && plain_name(&name)
            && !never_offered(&name)
            && !out.iter().any(|(n, _, _)| prefix::eq_ci(n, &name))
        {
            out.push((name, exe, how));
        }
    };
    for exe in exes {
        add(format!(".{}", exe.stem), exe, "dotfile:exe");
        for rule in rules.iter().filter(|r| prefix::eq_ci(r.exe, &exe.name)) {
            for name in rule.names {
                if name.starts_with('.') {
                    add((*name).to_owned(), exe, "dotfile:rule");
                }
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
    fn secrets_and_shared_folders_are_never_offered() {
        for name in SECRET_DOTFILES.iter().chain(SHARED_DOTFILES.iter()) {
            assert!(never_offered(name), "{name}");
            assert!(never_offered(&name.to_uppercase()), "{name}");
            assert!(never_offered(&format!("{name}.")), "{name}");
            assert!(never_offered(&format!("{name} ")), "{name}");
        }
        assert!(!never_offered(".vscode"));
        assert!(!never_offered(".sshd"));
    }

    #[test]
    fn no_built_in_rule_names_a_never_offered_dotfile() {
        for rule in RULES {
            for name in rule.names {
                assert!(name.starts_with('.') && !never_offered(name), "{name}");
            }
        }
    }
}
