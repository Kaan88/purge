//! Scanner REG-ACTIVESETUP (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-REG2): the Active Setup components
//! an installer registers so that Windows runs a command once for every user at logon.
//!
//! # Where
//!
//! - `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\<id>` and its 32-bit view: one key per
//!   component, `StubPath` the command, beside `Version`, `IsInstalled`, `Locale`, `ComponentID`,
//!   `DontAsk`, `LocalizedName` and the default (its name).
//! - `HKU\<SID>\Software\Microsoft\Active Setup\Installed Components\<id>`: each user's record that the
//!   component ran for that user (`Version`, `Locale`, ...), no command.
//!
//! The users are those of REG-PRIVACY (`reg_privacy::user_sids`): a machine-wide app's every loaded
//! user, a per-user app's own user only. Each list is read with one `subkeys()`, each component looked at
//! with one `values()` and one `key_info()`; the reference walk is not used.
//!
//! # When a component is the app's
//!
//! By its command only. `StubPath` is resolved as Windows runs it (`purge_index::sysobj::resolve_program`:
//! quoted or unambiguous program, no interpreter or host such as `rundll32`, `regsvr32`, `msiexec`,
//! `cmd`), the program must be written as its plain canonical path (no `\\?\`, `/`, short name or
//! `.`/`..` segment), and it must be a file at or under an InstallRoot or of the app's exe set that did
//! not outlive the uninstall unnamed by the installer's log (`ScanCtx::survived_unproven`). Every
//! absolute path among its arguments must be the app's too. A `StubPath` with `%NAME%` in it, one that
//! another program runs, one that runs a host, and a component with a value this scanner does not
//! know, with a subkey or with an id that is no plain name are not offered: the component may be
//! another program's, and running it once per user is what Active Setup is for. An id that the other
//! view holds in a shape not shown to be the app's is offered in neither view.
//!
//! Evidence: `ChainedRef` (Key scope) to the program, Tier A. A program in another app's root, one
//! another app's records name, or another product's MSI component on it blocks the component
//! (`InsideOtherApp`, `ReferencedByOtherApp`, ...).
//!
//! A user's record is offered only beside its machine component in the same scan: a record with that
//! id and no subkey, holding only `Version`, `Locale`, `IsInstalled`, `DontAsk` or the default. It
//! says nothing about the app by itself, so its evidence is lowered to Tier B; the blockers of the
//! component's files are its blockers too.
//!
//! # What a candidate says
//!
//! `Target::RegKey`, `Action::DeleteKey`, `Category::Registration`, the common blockers (a component
//! of the clean Windows of this build is not offered at all). The lists themselves are structural
//! (`purge_guard::containers::M4_VALUE_CONTAINERS`) and never candidates. The scanner is in
//! `UNVALIDATED_SCANNERS` (I5): at most Likely, never ticked, until the corpus gate.
//!
//! # Unknowns
//!
//! A list with more than [`MAX_ENTRIES`] entries is not looked at; a key that cannot be read (anything
//! but "not found") offers nothing; each adds one scan warning.

use std::collections::HashSet;

use purge_guard::prefix;
use purge_index::sysobj::{Env, ProgramRef, command_arguments, resolve_program};
use purge_model::{Action, Blocker, Candidate, Category, RootKind, Target, Tier};
use purge_source::types::{RegValue, SourceError};

use crate::com_class::warn_unread;
use crate::framework::{AppIdentityView, CandidateBuilder, RootSpec, ScanCtx, Scanner};
use crate::reg_exekeyed::{MAX_PATH_LEN, plain_name, plain_path};
use crate::reg_privacy::user_sids;

/// The scanner's catalog id.
pub const ID: &str = "REG-ACTIVESETUP";

/// The most entries of one list looked at; a longer list is not looked at at all.
pub const MAX_ENTRIES: usize = 1024;

/// The machine's component lists, both views.
pub const MACHINE_LISTS: [&str; 2] = [
    r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components",
];

/// The list below a user hive.
pub const USER_LIST: &str = r"Software\Microsoft\Active Setup\Installed Components";

/// The command value of a component.
pub const STUB_PATH: &str = "StubPath";

/// The values a machine component may hold (the default value is `""`).
pub const COMPONENT_VALUES: &[&str] = &[
    "",
    STUB_PATH,
    "Version",
    "IsInstalled",
    "Locale",
    "ComponentID",
    "DontAsk",
    "LocalizedName",
];

/// The values a user's record may hold.
pub const USER_VALUES: &[&str] = &["", "Version", "Locale", "IsInstalled", "DontAsk"];

/// What the scanner reads.
const ROOTS: &[RootSpec] = &[RootSpec::reg(
    r"*\SOFTWARE\Microsoft\Active Setup\Installed Components",
    Some(1),
)];

/// The lists as the guard spells them (`purge_guard::containers::M4_VALUE_CONTAINERS`).
pub const VALUE_CONTAINERS: &[&str] = &[r"*\SOFTWARE\Microsoft\Active Setup\Installed Components"];

/// The REG-ACTIVESETUP scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegActiveSetup;

impl Scanner for RegActiveSetup {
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
        let has_root = ctx.fp.roots.iter().any(|r| r.kind == RootKind::InstallRoot);
        if !has_root && ctx.fp.exes.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Candidate> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        // Every machine component: (id as stored, key, its program if the component is the app's).
        let mut components: Vec<(String, String, Option<StubProgram>)> = Vec::new();
        for list in MACHINE_LISTS {
            let Some(entries) = entries(ctx, ID, list) else {
                continue;
            };
            for entry in entries {
                let key = format!(r"{list}\{entry}");
                let program = component_program(ctx, &key);
                components.push((entry, key, program));
            }
        }
        // An id that the other view holds for somebody else is shared: offered in neither.
        let shared: Vec<String> = components
            .iter()
            .filter(|(_, _, program)| program.is_none())
            .map(|(id, _, _)| prefix::fold(id))
            .collect();
        // The machine components offered: (id as stored, the program, the blockers of its files).
        let mut offered: Vec<(String, String, Vec<Blocker>)> = Vec::new();
        for (entry, key, program) in components {
            let Some(program) = program else {
                continue;
            };
            if shared.contains(&prefix::fold(&entry)) {
                continue;
            }
            let target = Target::RegKey { path: key };
            if ctx.in_baseline(&target) {
                continue;
            }
            let mut b = ctx.candidate(ID, target, Action::DeleteKey, Category::Registration);
            if !b.chained_ref(Tier::A, &program.exe) {
                continue;
            }
            let blockers: Vec<Blocker> = std::iter::once(&program.exe)
                .chain(&program.args)
                .flat_map(|file| file_blockers(ctx, file))
                .collect();
            for blocker in &blockers {
                b.blocker(blocker.clone());
            }
            b.common_blockers();
            if push(&mut out, &mut seen, b) {
                offered.push((entry, program.exe, blockers));
            }
        }
        if offered.is_empty() {
            return out;
        }
        for sid in user_sids(ctx) {
            let list = format!(r"HKU\{sid}\{USER_LIST}");
            let Some(entries) = entries(ctx, ID, &list) else {
                continue;
            };
            for entry in entries {
                let Some((_, program, blockers)) =
                    offered.iter().find(|(id, _, _)| prefix::eq_ci(id, &entry))
                else {
                    continue;
                };
                let key = format!(r"{list}\{entry}");
                if !user_record(ctx, &key) {
                    continue;
                }
                let target = Target::RegKey { path: key };
                if ctx.in_baseline(&target) {
                    continue;
                }
                let mut b = ctx.candidate(ID, target, Action::DeleteKey, Category::Registration);
                if !b.chained_ref(Tier::A, program) {
                    continue;
                }
                b.cap_at_tier_b("a user's Active Setup record is named after the component alone");
                for blocker in blockers {
                    b.blocker(blocker.clone());
                }
                b.common_blockers();
                push(&mut out, &mut seen, b);
            }
        }
        out
    }
}

/// Keeps the candidate unless one on the same target was kept already; whether it was kept.
pub(crate) fn push(
    out: &mut Vec<Candidate>,
    seen: &mut HashSet<String>,
    b: CandidateBuilder<'_>,
) -> bool {
    let candidate = b.build();
    if seen.insert(candidate.id.0.clone()) {
        out.push(candidate);
        true
    } else {
        false
    }
}

/// The subkeys of a list that are plain names ([`plain_name`]), or `None` when it is absent, cannot be
/// read or has more than [`MAX_ENTRIES`] entries (each with one warning under `scanner`). Shared by the
/// M4-SCAN-REG2 scanners.
pub(crate) fn entries(ctx: &ScanCtx<'_>, scanner: &'static str, key: &str) -> Option<Vec<String>> {
    let names = match ctx.reg.subkeys(key) {
        Ok(names) => names,
        Err(SourceError::NotFound) => return None,
        Err(e) => {
            warn_unread(ctx, scanner, key, &e);
            return None;
        }
    };
    if names.len() > MAX_ENTRIES {
        ctx.ext.warn(
            scanner,
            format!("{key}: more than {MAX_ENTRIES} entries; none of them is looked at"),
        );
        return None;
    }
    Some(names.into_iter().filter(|n| plain_name(n)).collect())
}

/// The values of `key`; `None` when it is absent or cannot be read (one warning under `scanner`).
pub(crate) fn values(ctx: &ScanCtx<'_>, scanner: &'static str, key: &str) -> Option<Vec<RegValue>> {
    match ctx.reg.values(key) {
        Ok(values) => Some(values),
        Err(SourceError::NotFound) => None,
        Err(e) => {
            warn_unread(ctx, scanner, key, &e);
            None
        }
    }
}

/// Whether `key` has no subkey; `false` (with a warning under `scanner`) when its facts cannot be read.
pub(crate) fn has_no_subkey(ctx: &ScanCtx<'_>, scanner: &'static str, key: &str) -> bool {
    match ctx.reg.key_info(key) {
        Ok(info) => info.n_subkeys == 0,
        Err(SourceError::NotFound) => false,
        Err(e) => {
            warn_unread(ctx, scanner, key, &e);
            false
        }
    }
}

/// The program of a component and the paths among its arguments, all of them the app's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubProgram {
    /// The program `StubPath` runs, canonical.
    pub exe: String,
    /// The absolute paths among its arguments, canonical.
    pub args: Vec<String>,
}

/// The app's program a machine component runs, when the component is the app's (see the module
/// documentation); `None` otherwise.
fn component_program(ctx: &ScanCtx<'_>, key: &str) -> Option<StubProgram> {
    let values = values(ctx, ID, key)?;
    let mut stub: Option<String> = None;
    for value in &values {
        if !COMPONENT_VALUES
            .iter()
            .any(|v| prefix::eq_ci(v, &value.name))
        {
            // A value nobody documents for a component: not the shape of one component.
            return None;
        }
        if !value.data.is_complete() {
            return None;
        }
        if prefix::eq_ci(&value.name, STUB_PATH) {
            if value.data.has_text_after_nul() || stub.is_some() {
                return None;
            }
            stub = Some(value.data.string()?);
        }
    }
    let program = stub_program(ctx, &stub?)?;
    has_no_subkey(ctx, ID, key).then_some(program)
}

/// The app's program a `StubPath` command runs, and the absolute paths among its arguments, when the
/// command is plain (at most [`MAX_PATH_LEN`] characters, no `%`, no control character), runs one file
/// that is no host, and every path in it is the app's; `None` otherwise.
pub fn stub_program(ctx: &ScanCtx<'_>, command: &str) -> Option<StubProgram> {
    let command = command.trim();
    if command.is_empty()
        || command.chars().count() > MAX_PATH_LEN
        || command.contains('%')
        || command.chars().any(char::is_control)
    {
        return None;
    }
    let env = Env::new(ctx.env.iter());
    let ProgramRef::File(exe) = resolve_program(command, &env) else {
        return None;
    };
    // The program as written must be its canonical path, plainly (no `\\?\`, `/`, short name, `.`
    // or `..` segment the resolver would have taken away).
    let written = command.strip_prefix('"').unwrap_or(command);
    let plain = written
        .get(..exe.len())
        .and_then(|head| plain_path(ctx, head))
        .is_some_and(|path| prefix::is_same(&path, &exe));
    if !plain || !own_file(ctx, &exe) {
        return None;
    }
    let folded = prefix::fold(command);
    let mut args = Vec::new();
    for arg in command_arguments(command, &env) {
        match arg {
            // An argument is the app's when it is one of its files, written as it is.
            ProgramRef::File(path)
                if own_file(ctx, &path)
                    && plain_path(ctx, &path).is_some()
                    && folded.contains(&prefix::fold(&path)) =>
            {
                args.push(path)
            }
            // An argument that names somebody else's file, or a path that cannot be told.
            _ => return None,
        }
    }
    Some(StubProgram { exe, args })
}

/// Whether `path` is the app's by its path: at or under an InstallRoot, or a file of the exe set, and
/// not a file of the user's own that outlived the uninstall.
pub(crate) fn own_file(ctx: &ScanCtx<'_>, path: &str) -> bool {
    (ctx.inside_install_root(path).is_some() || ctx.is_app_file(path))
        && !ctx.survived_unproven(path)
}

/// Whether the user's record `key` has the shape Windows writes: no subkey, only the values of
/// [`USER_VALUES`].
fn user_record(ctx: &ScanCtx<'_>, key: &str) -> bool {
    let Some(values) = values(ctx, ID, key) else {
        return false;
    };
    values.iter().all(|v| {
        USER_VALUES
            .iter()
            .any(|known| prefix::eq_ci(known, &v.name))
    }) && has_no_subkey(ctx, ID, key)
}

/// The blockers a file the entry names gives it: another product's MSI component on it,
/// another app's root at or around it, another app's record of it.
pub(crate) fn file_blockers(ctx: &ScanCtx<'_>, path: &str) -> Vec<Blocker> {
    let mut out = ctx.msi_blockers(&Target::Path {
        path: path.to_owned(),
    });
    for blocker in ctx.other_apps.path_blockers(path) {
        if matches!(
            blocker,
            Blocker::InsideOtherApp { .. } | Blocker::ReferencedByOtherApp { .. }
        ) && !out.contains(&blocker)
        {
            out.push(blocker);
        }
    }
    out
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
