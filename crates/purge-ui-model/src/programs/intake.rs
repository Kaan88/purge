//! The scan intake of the Programs page (docs/DESIGN_1_0.md, "Programs and scan intake"): what a
//! drop on the window, or "Scan a folder…", is to be scanned as. Read-only and pure: the file
//! system is asked through [`DropFs`], which never opens, runs or resolves through the shell
//! (a shortcut's target is read from its file, `purge_win::shelllink`), and the page's programs
//! are given as [`KnownProgram`]s.
//!
//! The rules (spec "scan intake"):
//! - Nothing dropped is launched: not an uninstaller, not a shortcut's command, not a URL.
//! - A target inside a registered program's folder is that program: its normal route (or its
//!   recorded scan when there is one). Two or more programs that claim it need a choice.
//! - A portable executable or a folder goes to the forced-scan review, whose scan starts with
//!   nothing ticked.
//! - An executable alone never makes a broad folder (a drive, Program Files, a profile's
//!   Desktop or Downloads...) the folder to scan: the user picks the program's own folder.
//! - Several items, a missing one, a URL, or a shortcut with no readable target are explained in
//!   place and go nowhere.
//! - A network location (a `\\host\share` path, or a mapped network drive) is explained in place
//!   and never asked about: asking would open a connection to that host with the user's
//!   credentials, and could hold the window for a network timeout. Purge scans this PC only.

use purge_model::ProgramId;

/// What the file system says of a path (or would say: the walk and the tests give their own).
pub trait DropFs {
    /// `Some(true)` for a folder, `Some(false)` for a file, `None` when nothing is there.
    fn kind(&self, path: &str) -> Option<bool>;
    /// A shortcut's target as its file records it, or why it has none Purge can read. Never
    /// resolved through the shell (that may search the disk or start a program).
    fn shortcut_target(&self, path: &str) -> Result<String, String>;
    /// Whether `path` is on another computer, decided without touching it: a UNC path here; the
    /// window's file system adds a mapped network drive.
    fn remote(&self, path: &str) -> bool {
        unc(path)
    }
}

/// A `\\host\share` path (`\\?\UNC\host\share` too), as opposed to a local or device path
/// (`\\?\C:\`, `\\.\`).
pub fn unc(path: &str) -> bool {
    let lower = path.trim().replace('/', "\\").to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix(r"\\?\")
        .or_else(|| lower.strip_prefix(r"\\.\"))
    {
        return rest.starts_with(r"unc\");
    }
    lower.starts_with(r"\\")
}

/// The drive letter a local path starts with (`C:\x`, `\\?\C:\x`), if any.
pub fn drive_letter(path: &str) -> Option<char> {
    let t = path.trim().replace('/', "\\");
    let t = t
        .strip_prefix(r"\\?\")
        .or_else(|| t.strip_prefix(r"\\.\"))
        .unwrap_or(&t);
    let b = t.as_bytes();
    (b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic()).then(|| b[0] as char)
}

/// A program of the list, with what the intake matches a dropped target against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownProgram {
    /// The program.
    pub id: ProgramId,
    /// Its name.
    pub name: String,
    /// Its install folder, when the list knows it.
    pub location: Option<String>,
}

/// What was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DroppedKind {
    /// A `.lnk` shortcut.
    Shortcut,
    /// A program file (`.exe`).
    Program,
    /// Another file.
    File,
    /// A folder.
    Folder,
    /// A web link (`.url`, or text that is a URL).
    Link,
    /// Nothing is there any more.
    Missing,
}

/// What the target matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntakeMatch {
    /// One registered program: its normal route.
    Registered {
        /// The program.
        id: ProgramId,
        /// Its name.
        name: String,
    },
    /// Several registered programs claim the target: the user chooses one.
    Several(Vec<(ProgramId, String)>),
    /// No registered uninstaller: the forced-scan review.
    Portable,
    /// Nothing can be scanned from it; the reason is [`DropPlan::problem`].
    Refused,
}

/// The dropped-target sheet: what it says and where its primary button goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropPlan {
    /// The full path dropped (the first one when several were).
    pub dropped: String,
    /// Its last part: "Process Explorer.lnk".
    pub dropped_name: String,
    /// What it is.
    pub kind: DroppedKind,
    /// The sheet's heading: "Review dropped shortcut" or "Review dropped target".
    pub heading: &'static str,
    /// The "Dropped" fact: the path, and " · shortcut" for one.
    pub dropped_fact: String,
    /// The target a shortcut resolves to (the path itself otherwise); `None` when unresolved.
    pub target: Option<String>,
    /// The "Resolves to" fact.
    pub resolves_fact: String,
    /// The match.
    pub matched: IntakeMatch,
    /// The "Match" fact.
    pub match_fact: String,
    /// The folder the forced scan would look in; `None` until the user picks one.
    pub folder: Option<String>,
    /// Why nothing can go on from here, said in place; `None` when it can.
    pub problem: Option<String>,
}

impl DropPlan {
    /// Whether the primary button can go on.
    pub fn can_continue(&self) -> bool {
        match &self.matched {
            IntakeMatch::Registered { .. } => true,
            IntakeMatch::Portable => self.folder.is_some() && self.problem.is_none(),
            IntakeMatch::Several(_) | IntakeMatch::Refused => false,
        }
    }

    /// The user chose one of several programs: the plan becomes that program's.
    pub fn choose(&mut self, id: &ProgramId) -> bool {
        let IntakeMatch::Several(list) = &self.matched else {
            return false;
        };
        let Some((id, name)) = list.iter().find(|(p, _)| p == id).cloned() else {
            return false;
        };
        self.match_fact = text::registered(&name);
        self.matched = IntakeMatch::Registered { id, name };
        self.problem = None;
        true
    }

    /// The user picked the folder to scan ("Change…"): a broad folder, or one on another
    /// computer as `fs` decides it for a drop (a mapped network drive too), is refused in place.
    pub fn set_folder(&mut self, folder: &str, fs: &dyn DropFs) {
        let folder = trim_slash(folder.trim());
        if folder.is_empty() {
            return;
        }
        if fs.remote(folder) {
            self.folder = None;
            self.problem = Some(text::REMOTE.to_owned());
        } else if broad(folder) {
            self.folder = None;
            self.problem = Some(text::broad(folder));
        } else {
            self.folder = Some(folder.to_owned());
            if self.matched == IntakeMatch::Portable {
                self.problem = None;
            }
        }
    }

    /// The primary button's label.
    pub fn primary(&self) -> &'static str {
        match self.matched {
            IntakeMatch::Registered { .. } => text::SHOW_PROGRAM,
            _ => text::REVIEW_TARGET,
        }
    }
}

/// The words of the intake.
pub mod text {
    /// Heading for a shortcut.
    pub const HEADING_SHORTCUT: &str = "Review dropped shortcut";
    /// Heading for anything else.
    pub const HEADING_TARGET: &str = "Review dropped target";
    /// The notice under the facts.
    pub const NOTICE: &str =
        "Shortcuts are resolved without opening them. A forced scan starts with nothing ticked.";
    /// The primary button of a forced scan.
    pub const REVIEW_TARGET: &str = "Review scan target\u{2026}";
    /// The primary button of a registered program.
    pub const SHOW_PROGRAM: &str = "Show the program";
    /// Unresolved target.
    pub const UNRESOLVED: &str = "Purge resolves the target before scanning.";
    /// A refused target's match.
    pub const CHECK_TARGET: &str = "Check the target before scanning";
    /// A portable program.
    pub const PORTABLE: &str = "Portable program \u{b7} no registered uninstaller";
    /// A folder with no registered program.
    pub const FOLDER: &str = "Folder \u{b7} no registered uninstaller";
    /// Several programs.
    pub const SEVERAL: &str = "More than one program uses this folder. Choose the one to show.";
    /// Several items dropped.
    pub fn several_dropped(n: usize) -> String {
        format!("{n} items were dropped. Drop one program, folder or shortcut at a time.")
    }
    /// A web link.
    pub const LINK: &str = "This is a web link. Purge does not open links; drop a program, a folder or a shortcut to one.";
    /// Gone.
    pub const MISSING: &str = "This item is not there any more. Nothing was scanned.";
    /// A shortcut whose target is not a path.
    pub fn no_target(why: &str) -> String {
        format!("Purge could not read where this shortcut points ({why}). Nothing was opened.")
    }
    /// A dropped item on another computer.
    pub const REMOTE: &str =
        "This is on a network location. Purge scans this PC only, so it did not open it.";
    /// A shortcut that points to another computer.
    pub fn remote_target(target: &str) -> String {
        format!(
            "The shortcut points to a network location ({target}). Purge scans this PC only, so it did not contact it."
        )
    }
    /// A shortcut's target that is gone.
    pub const TARGET_MISSING: &str =
        "The shortcut points to something that is not there any more. Nothing was scanned.";
    /// A file that is not a program.
    pub const NOT_A_PROGRAM: &str =
        "This is a file, not a program. Drop the program's own file or its folder.";
    /// A broad folder.
    pub fn broad(folder: &str) -> String {
        format!("{folder} holds more than one program. Choose the program's own folder to scan.")
    }
    /// A registered program.
    pub fn registered(name: &str) -> String {
        format!("Registered program \u{b7} {name}")
    }
    /// The "Dropped" fact of a shortcut.
    pub fn shortcut_fact(path: &str) -> String {
        format!("{path} \u{b7} shortcut")
    }
}

/// The plan for what was dropped: `paths` as the window gave them.
pub fn plan(paths: &[String], fs: &dyn DropFs, programs: &[KnownProgram]) -> Option<DropPlan> {
    let first = paths.first()?;
    let dropped = first.clone();
    let dropped_name = last_part(&dropped).to_owned();
    let lower = dropped.to_ascii_lowercase();
    let is_url =
        lower.starts_with("http:") || lower.starts_with("https:") || lower.ends_with(".url");
    let remote = !is_url && fs.remote(&dropped);
    let exists = if is_url || remote {
        None
    } else {
        fs.kind(&dropped)
    };
    let kind = if is_url {
        DroppedKind::Link
    } else if remote {
        DroppedKind::File
    } else {
        match exists {
            None => DroppedKind::Missing,
            Some(true) => DroppedKind::Folder,
            Some(false) if lower.ends_with(".lnk") => DroppedKind::Shortcut,
            Some(false) if lower.ends_with(".exe") => DroppedKind::Program,
            Some(false) => DroppedKind::File,
        }
    };
    let mut p = DropPlan {
        dropped_fact: if kind == DroppedKind::Shortcut {
            text::shortcut_fact(&dropped)
        } else {
            dropped.clone()
        },
        heading: if kind == DroppedKind::Shortcut {
            text::HEADING_SHORTCUT
        } else {
            text::HEADING_TARGET
        },
        dropped,
        dropped_name,
        kind,
        target: None,
        resolves_fact: text::UNRESOLVED.to_owned(),
        matched: IntakeMatch::Refused,
        match_fact: text::CHECK_TARGET.to_owned(),
        folder: None,
        problem: None,
    };
    if paths.len() > 1 {
        p.problem = Some(text::several_dropped(paths.len()));
        return Some(p);
    }
    if remote {
        p.problem = Some(text::REMOTE.to_owned());
        return Some(p);
    }
    // What the dropped item stands for: itself, or a shortcut's target.
    let target = match kind {
        DroppedKind::Link => {
            p.problem = Some(text::LINK.to_owned());
            return Some(p);
        }
        DroppedKind::Missing => {
            p.problem = Some(text::MISSING.to_owned());
            return Some(p);
        }
        DroppedKind::Shortcut => match fs.shortcut_target(&p.dropped) {
            Ok(t) if is_web(&t) => {
                p.resolves_fact = t;
                p.problem = Some(text::LINK.to_owned());
                return Some(p);
            }
            Ok(t) => t,
            Err(why) => {
                p.problem = Some(text::no_target(&why));
                return Some(p);
            }
        },
        _ => p.dropped.clone(),
    };
    p.resolves_fact = target.clone();
    if fs.remote(&target) {
        // Not asked about: that would contact the host (`DropFs::remote`).
        p.problem = Some(text::remote_target(&target));
        return Some(p);
    }
    p.target = Some(target.clone());
    let target_kind = fs.kind(&target);
    let Some(is_dir) = target_kind else {
        p.problem = Some(text::TARGET_MISSING.to_owned());
        return Some(p);
    };
    let program_file = target.to_ascii_lowercase().ends_with(".exe");
    if !is_dir && !program_file {
        p.problem = Some(text::NOT_A_PROGRAM.to_owned());
        return Some(p);
    }
    // A registered program whose folder holds the target (or is it).
    let mut owners: Vec<(ProgramId, String)> = programs
        .iter()
        .filter(|k| {
            k.location
                .as_deref()
                .map(trim_slash)
                .is_some_and(|loc| !loc.is_empty() && !broad(loc) && within(&target, loc))
        })
        .map(|k| (k.id.clone(), k.name.clone()))
        .collect();
    owners.dedup_by(|a, b| a.0 == b.0);
    match owners.len() {
        0 => {}
        1 => {
            let (id, name) = owners.remove(0);
            p.match_fact = text::registered(&name);
            p.matched = IntakeMatch::Registered { id, name };
            return Some(p);
        }
        _ => {
            p.match_fact = text::SEVERAL.to_owned();
            p.problem = Some(text::SEVERAL.to_owned());
            p.matched = IntakeMatch::Several(owners);
            return Some(p);
        }
    }
    p.matched = IntakeMatch::Portable;
    p.match_fact = if is_dir {
        text::FOLDER.to_owned()
    } else {
        text::PORTABLE.to_owned()
    };
    // The folder to scan: the folder itself, or the program file's own folder unless that is a
    // broad one, which an executable alone never makes Purge's to scan.
    let folder = if is_dir {
        trim_slash(&target).to_owned()
    } else {
        parent(&target).to_owned()
    };
    p.set_folder(&folder, fs);
    if p.folder.is_none() && p.problem.is_none() {
        p.problem = Some(text::broad(&folder));
    }
    Some(p)
}

/// "Scan a folder…": the same review, from a folder the user picked.
pub fn plan_folder(folder: &str, fs: &dyn DropFs, programs: &[KnownProgram]) -> Option<DropPlan> {
    plan(&[folder.to_owned()], fs, programs)
}

fn is_web(target: &str) -> bool {
    let t = target.to_ascii_lowercase();
    t.starts_with("http:") || t.starts_with("https:") || t.contains("://")
}

fn last_part(path: &str) -> &str {
    trim_slash(path).rsplit(['\\', '/']).next().unwrap_or(path)
}

fn trim_slash(path: &str) -> &str {
    let t = path.trim_end_matches(['\\', '/']);
    // "C:\" stays a root, not "C:".
    if t.len() == 2 && t.ends_with(':') {
        &path[..path.len().min(3)]
    } else {
        t
    }
}

fn parent(path: &str) -> &str {
    let t = trim_slash(path);
    match t.rfind(['\\', '/']) {
        Some(2) if t.as_bytes().get(1) == Some(&b':') => &t[..3],
        Some(i) => &t[..i],
        None => t,
    }
}

/// Whether `path` is `folder` or inside it, by path parts and without regard to case.
fn within(path: &str, folder: &str) -> bool {
    let folder = trim_slash(folder).replace('/', "\\").to_lowercase();
    let path = trim_slash(path).replace('/', "\\").to_lowercase();
    match path.strip_prefix(folder.as_str()) {
        Some(rest) => rest.is_empty() || rest.starts_with('\\') || folder.ends_with('\\'),
        None => false,
    }
}

/// A folder that holds more than one program's files: a drive's root, Windows, Program Files,
/// ProgramData, a profile and its Desktop, Documents, Downloads and AppData folders.
pub fn broad(folder: &str) -> bool {
    let f = trim_slash(folder).replace('/', "\\").to_ascii_lowercase();
    let parts: Vec<&str> = f.split('\\').filter(|s| !s.is_empty()).collect();
    match parts.as_slice() {
        [] | [_] => true,
        [_, top] => matches!(
            *top,
            "windows" | "program files" | "program files (x86)" | "programdata" | "users"
        ),
        [_, "users", _] => true,
        [_, "users", _, rest @ ..] => matches!(
            rest,
            ["desktop"]
                | ["documents"]
                | ["downloads"]
                | ["appdata"]
                | ["appdata", "local"]
                | ["appdata", "roaming"]
                | ["appdata", "locallow"]
                | ["appdata", "local", "programs"]
                | ["appdata", "local", "temp"]
        ),
        [_, "windows", ..] => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Fs {
        kinds: HashMap<String, bool>,
        links: HashMap<String, Result<String, String>>,
        remote: Option<char>,
    }

    impl Fs {
        fn new() -> Fs {
            Fs {
                kinds: HashMap::new(),
                links: HashMap::new(),
                remote: None,
            }
        }
        /// A drive letter mapped to a share.
        fn remote_drive(mut self, d: char) -> Fs {
            self.remote = Some(d);
            self
        }
        fn dir(mut self, p: &str) -> Fs {
            self.kinds.insert(p.to_ascii_lowercase(), true);
            self
        }
        fn file(mut self, p: &str) -> Fs {
            self.kinds.insert(p.to_ascii_lowercase(), false);
            self
        }
        fn link(mut self, p: &str, to: Result<&str, &str>) -> Fs {
            self.kinds.insert(p.to_ascii_lowercase(), false);
            self.links.insert(
                p.to_ascii_lowercase(),
                to.map(str::to_owned).map_err(str::to_owned),
            );
            self
        }
    }

    impl DropFs for Fs {
        fn kind(&self, path: &str) -> Option<bool> {
            self.kinds.get(&path.to_ascii_lowercase()).copied()
        }
        fn shortcut_target(&self, path: &str) -> Result<String, String> {
            self.links
                .get(&path.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| Err("no link".into()))
        }
        fn remote(&self, path: &str) -> bool {
            unc(path)
                || self
                    .remote
                    .zip(drive_letter(path))
                    .is_some_and(|(d, l)| d.eq_ignore_ascii_case(&l))
        }
    }

    fn known(key: &str, name: &str, loc: Option<&str>) -> KnownProgram {
        KnownProgram {
            id: format!("HKLM|64|{key}").parse().expect("an id"),
            name: name.into(),
            location: loc.map(str::to_owned),
        }
    }

    fn programs() -> Vec<KnownProgram> {
        vec![
            known(
                "Firefox",
                "Mozilla Firefox",
                Some(r"C:\Program Files\Mozilla Firefox\"),
            ),
            known("Odd", "Odd Tool", Some(r"C:\Program Files")),
            known("NoLoc", "No Location", None),
        ]
    }

    const LNK: &str = r"C:\Users\Sample\Desktop\Process Explorer.lnk";
    const EXE: &str = r"D:\Portable\ProcessExplorer\procexp64.exe";

    #[test]
    fn a_shortcut_to_a_portable_program_is_read_not_run_and_proposes_its_folder() {
        let fs = Fs::new().link(LNK, Ok(EXE)).file(EXE);
        let p = plan(&[LNK.into()], &fs, &programs()).expect("a plan");
        assert_eq!(p.kind, DroppedKind::Shortcut);
        assert_eq!(p.heading, "Review dropped shortcut");
        assert_eq!(p.dropped_name, "Process Explorer.lnk");
        assert_eq!(p.dropped_fact, format!("{LNK} · shortcut"));
        assert_eq!(p.resolves_fact, EXE);
        assert_eq!(p.matched, IntakeMatch::Portable);
        assert_eq!(p.match_fact, "Portable program · no registered uninstaller");
        assert_eq!(p.folder.as_deref(), Some(r"D:\Portable\ProcessExplorer"));
        assert!(p.can_continue());
        assert_eq!(p.primary(), "Review scan target…");
    }

    #[test]
    fn a_target_in_a_registered_folder_is_that_program_whatever_the_case() {
        let exe = r"c:\program files\mozilla firefox\firefox.exe";
        let fs = Fs::new().file(exe);
        let p = plan(&[exe.into()], &fs, &programs()).expect("a plan");
        assert_eq!(p.heading, "Review dropped target");
        let IntakeMatch::Registered { name, .. } = &p.matched else {
            panic!("{:?}", p.matched)
        };
        assert_eq!(name, "Mozilla Firefox");
        assert_eq!(p.match_fact, "Registered program · Mozilla Firefox");
        assert!(p.can_continue());
        assert_eq!(p.primary(), "Show the program");
        // A sibling folder that only starts with the same letters is not inside it.
        let other = r"C:\Program Files\Mozilla Firefox Beta\firefox.exe";
        let p = plan(&[other.into()], &Fs::new().file(other), &programs()).expect("a plan");
        assert_eq!(p.matched, IntakeMatch::Portable);
    }

    #[test]
    fn a_registered_broad_folder_claims_nothing() {
        // "Odd Tool" says its folder is Program Files: that names no program's files.
        let exe = r"C:\Program Files\Thing\thing.exe";
        let p = plan(&[exe.into()], &Fs::new().file(exe), &programs()).expect("a plan");
        assert_eq!(p.matched, IntakeMatch::Portable);
        assert_eq!(p.folder.as_deref(), Some(r"C:\Program Files\Thing"));
    }

    #[test]
    fn several_owners_need_a_choice() {
        let mut list = programs();
        list.push(known(
            "Firefox2",
            "Firefox Helper",
            Some(r"C:\Program Files\Mozilla Firefox"),
        ));
        let exe = r"C:\Program Files\Mozilla Firefox\firefox.exe";
        let mut p = plan(&[exe.into()], &Fs::new().file(exe), &list).expect("a plan");
        let IntakeMatch::Several(owners) = &p.matched else {
            panic!("{:?}", p.matched)
        };
        assert_eq!(owners.len(), 2);
        assert!(!p.can_continue(), "a choice first");
        assert!(p.problem.is_some());
        let second = owners[1].0.clone();
        assert!(p.choose(&second));
        assert!(p.can_continue());
        assert_eq!(p.match_fact, "Registered program · Firefox Helper");
        assert!(!p.choose(&second), "once chosen it is one program");
    }

    #[test]
    fn an_executable_alone_never_makes_a_broad_folder_the_scan() {
        for exe in [
            r"C:\Users\Sample\Desktop\tool.exe",
            r"C:\Users\Sample\Downloads\setup.exe",
            r"D:\tool.exe",
            r"C:\Program Files\tool.exe",
            r"C:\Windows\System32\notepad.exe",
        ] {
            let p = plan(&[exe.into()], &Fs::new().file(exe), &programs()).expect("a plan");
            assert_eq!(p.matched, IntakeMatch::Portable, "{exe}");
            assert_eq!(p.folder, None, "{exe}");
            assert!(!p.can_continue(), "{exe}");
            assert!(
                p.problem
                    .as_deref()
                    .is_some_and(|s| s.contains("Choose the program's own folder")),
                "{exe}: {:?}",
                p.problem
            );
        }
    }

    #[test]
    fn change_picks_a_folder_and_refuses_a_broad_one_in_place() {
        let exe = r"C:\Users\Sample\Desktop\tool.exe";
        let mut p = plan(&[exe.into()], &Fs::new().file(exe), &programs()).expect("a plan");
        let fs = Fs::new().file(exe);
        p.set_folder(r"C:\Tools\Tool\", &fs);
        assert_eq!(p.folder.as_deref(), Some(r"C:\Tools\Tool"));
        assert!(p.problem.is_none() && p.can_continue());
        p.set_folder(r"C:\Users\Sample", &fs);
        assert_eq!(p.folder, None);
        assert!(!p.can_continue());
    }

    #[test]
    fn a_dropped_folder_is_scanned_as_itself() {
        let dir = r"D:\Portable\ProcessExplorer\";
        let p = plan(&[dir.into()], &Fs::new().dir(dir), &programs()).expect("a plan");
        assert_eq!(p.kind, DroppedKind::Folder);
        assert_eq!(p.match_fact, "Folder · no registered uninstaller");
        assert_eq!(p.folder.as_deref(), Some(r"D:\Portable\ProcessExplorer"));
        assert_eq!(p.dropped_name, "ProcessExplorer");
    }

    #[test]
    fn links_missing_items_several_items_and_unreadable_shortcuts_are_explained_in_place() {
        let fs = Fs::new()
            .link(LNK, Err("an installer's advertised shortcut"))
            .link(r"C:\x\web.lnk", Ok("https://example.com/"))
            .file(r"C:\x\notes.txt");
        let refused = |paths: &[&str]| {
            let paths: Vec<String> = paths.iter().map(|s| s.to_string()).collect();
            let p = plan(&paths, &fs, &programs()).expect("a plan");
            assert!(!p.can_continue(), "{paths:?}");
            assert_eq!(p.folder, None, "{paths:?}");
            p.problem.expect("a reason")
        };
        assert!(refused(&["https://example.com/"]).contains("web link"));
        assert!(refused(&[r"C:\x\site.url"]).contains("web link"));
        assert!(refused(&[r"C:\x\web.lnk"]).contains("web link"));
        assert!(refused(&[r"C:\gone\tool.exe"]).contains("not there any more"));
        assert!(refused(&[LNK]).contains("advertised shortcut"));
        assert!(refused(&[r"C:\x\notes.txt"]).contains("not a program"));
        assert_eq!(
            refused(&[EXE, LNK]),
            "2 items were dropped. Drop one program, folder or shortcut at a time."
        );
        assert!(plan(&[], &fs, &programs()).is_none());
    }

    /// A file system that fails the test when a network path is asked about.
    struct NoNetwork(Fs);

    impl DropFs for NoNetwork {
        fn kind(&self, path: &str) -> Option<bool> {
            assert!(!unc(path), "{path} was asked about");
            self.0.kind(path)
        }
        fn shortcut_target(&self, path: &str) -> Result<String, String> {
            self.0.shortcut_target(path)
        }
    }

    #[test]
    fn a_network_location_is_explained_and_never_asked_about() {
        let fs = NoNetwork(
            Fs::new()
                .link(r"C:\x\share.lnk", Ok(r"\\files\tools\tool.exe"))
                .link(r"C:\x\long.lnk", Ok(r"\\?\UNC\files\tools\tool.exe"))
                .file(r"\\?\C:\Tools\tool.exe"),
        );
        let p = plan(&[r"C:\x\share.lnk".into()], &fs, &[]).expect("a plan");
        assert_eq!(p.matched, IntakeMatch::Refused);
        assert_eq!(p.target, None);
        assert_eq!(
            p.problem.as_deref(),
            Some(
                r"The shortcut points to a network location (\\files\tools\tool.exe). Purge scans this PC only, so it did not contact it."
            )
        );
        let p = plan(&[r"C:\x\long.lnk".into()], &fs, &[]).expect("a plan");
        assert!(p.problem.is_some_and(|e| e.contains("network location")));
        for dropped in [r"\\files\tools\tool.exe", "//files/tools"] {
            let p = plan(&[dropped.into()], &fs, &[]).expect("a plan");
            assert_eq!(p.problem.as_deref(), Some(text::REMOTE), "{dropped}");
            assert!(!p.can_continue());
        }
        // A long local path is local.
        let p = plan(&[r"\\?\C:\Tools\tool.exe".into()], &fs, &[]).expect("a plan");
        assert_eq!(p.matched, IntakeMatch::Portable);
        // "Change..." to a share is refused in place.
        let mut p = p;
        p.set_folder(r"\\files\tools", &fs);
        assert_eq!(
            (p.folder.as_deref(), p.problem.as_deref()),
            (None, Some(text::REMOTE))
        );
        // So is a folder the file system calls remote (a mapped network drive), as a drop of
        // that path is, in a long path too.
        let mapped = Fs::new().file(r"C:\Tools\tool.exe").remote_drive('Z');
        for folder in [r"Z:\tools", r"\\?\Z:\tools"] {
            let mut p = plan(&[r"C:\Tools\tool.exe".into()], &mapped, &[]).expect("a plan");
            assert!(p.can_continue(), "{folder}: {:?}", p.problem);
            p.set_folder(folder, &mapped);
            assert_eq!(
                (p.folder.as_deref(), p.problem.as_deref()),
                (None, Some(text::REMOTE)),
                "{folder}"
            );
            let d = plan(&[format!(r"{folder}\x.exe")], &mapped, &[]).expect("a plan");
            assert_eq!(d.problem.as_deref(), Some(text::REMOTE), "{folder}");
        }
        assert_eq!(drive_letter(r"\\?\z:\x"), Some('z'));
        assert_eq!(drive_letter("C:/x"), Some('C'));
        assert_eq!(drive_letter(r"\\host\share"), None);
        assert!(unc(r"\\host\share") && unc(r"\\?\unc\host\share"));
        assert!(!unc(r"C:\x") && !unc(r"\\?\C:\x") && !unc(r"\\.\C:"));
    }

    #[test]
    fn broad_folders() {
        for f in [
            r"C:\",
            "C:",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Program Files",
            r"C:\Program Files (x86)\",
            r"C:\ProgramData",
            r"C:\Users\Sam",
            r"C:\Users\Sam\AppData\Local",
            r"C:\Users\Sam\AppData\Local\Programs",
            r"C:\Users\Sam\Downloads",
        ] {
            assert!(broad(f), "{f}");
        }
        for f in [
            r"C:\Program Files\7-Zip",
            r"C:\Users\Sam\AppData\Local\Discord",
            r"D:\Portable\ProcessExplorer",
            r"C:\Users\Sam\Desktop\Tool",
        ] {
            assert!(!broad(f), "{f}");
        }
    }
}
