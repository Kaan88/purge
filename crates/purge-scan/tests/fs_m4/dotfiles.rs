//! FS-DOTFILES: dot-folders and dotfiles of the app in the profile root; always user data; never a
//! secrets store or a shared folder, by any match.

use purge_model::{Action, Band, Blocker, Category, EvidenceKind, ExeFile, ScanMode, Scope, Tier};
use purge_scan::fs_dotfiles::{DotRule, FsDotfiles, SECRET_DOTFILES};
use purge_source::fixture::Fixture;

use crate::world::*;

const APP_DOT: &str = r"C:\Users\tester\.appmain";

fn dot_dir(fx: &mut Fixture, name: &str) -> String {
    let dir = format!(r"{PROFILE}\{name}");
    fx.add_dir(&dir);
    fx.add_file(&format!(r"{dir}\settings.json"), 100);
    dir
}

fn dot_file(fx: &mut Fixture, name: &str) -> String {
    let path = format!(r"{PROFILE}\{name}");
    fx.add_file(&path, 100);
    path
}

fn add_exe(world: &mut World, name: &str) {
    world.fp.exes.push(ExeFile {
        path: app_file(name),
        main: false,
    });
}

/// §5.2 (1), plan test: `.appmain` of `AppMain.exe`, as user data (with the `UserData` blocker), on
/// the name alone; Likely and unticked.
#[test]
fn the_apps_dot_folder_is_offered_as_user_data() {
    let mut fx = machine();
    dot_dir(&mut fx, ".appmain");
    let world = World::new(fx).ready();
    let found = world.dotfiles();
    assert_eq!(spots(&found), [APP_DOT]);
    let c = get(&found, APP_DOT);
    assert_eq!(c.action, Action::Quarantine);
    assert_eq!(c.category, Category::UserData);
    assert!(c.blockers.contains(&Blocker::UserData));
    assert!(has(c, EvidenceKind::ChainedRef, Tier::B));
    assert!(
        c.evidence
            .iter()
            .all(|e| e.scope == Scope::Value && e.tier != Tier::A)
    );
    assert_eq!(band(c), Band::Likely);
    assert!(!decision(c, ScanMode::Post, true).preselected);
    assert_eq!(c.child_count, Some(1));
    assert_eq!(denied(&world, c), None);
    never_safe_or_ticked(c);
}

/// By the built-in rules: `.vscode` of `Code.exe`, the depth-1 history files of §5.6; each user data.
#[test]
fn the_built_in_rules_name_folders_and_history_files() {
    let mut fx = machine();
    let vscode = dot_dir(&mut fx, ".vscode");
    let history = dot_file(&mut fx, ".python_history");
    let node = dot_file(&mut fx, ".node_repl_history");
    let mut world = World::new(fx);
    for exe in ["Code.exe", "python.exe", "node.exe"] {
        add_exe(&mut world, exe);
    }
    let found = world.ready().dotfiles();
    let mut got = spots(&found);
    got.sort();
    let mut want = vec![vscode, history, node];
    want.sort();
    assert_eq!(got, want);
    for c in &found {
        assert_eq!(c.category, Category::UserData);
        never_safe_or_ticked(c);
    }
}

/// Plan test: every row is `UserData`, whatever matched it.
#[test]
fn every_row_is_user_data() {
    let mut fx = machine();
    dot_dir(&mut fx, ".appmain");
    dot_dir(&mut fx, ".vscode");
    dot_file(&mut fx, ".lesshst");
    let mut world = World::new(fx);
    add_exe(&mut world, "Code.exe");
    add_exe(&mut world, "less.exe");
    let found = world.ready().dotfiles();
    assert_eq!(found.len(), 3);
    assert!(
        found
            .iter()
            .all(|c| c.category == Category::UserData && c.blockers.contains(&Blocker::UserData))
    );
}

/// §5.2 (2): a name another installed program has (`Shared.exe`) gives nothing; nor a generic one.
#[test]
fn not_for_an_exe_name_another_program_has() {
    let mut fx = machine();
    dot_dir(&mut fx, ".shared");
    dot_dir(&mut fx, ".setup");
    assert!(World::new(fx).ready().dotfiles().is_empty());
}

/// Shared folders are never offered whole, also when a rule or an exe names them.
#[test]
fn shared_folders_are_never_offered() {
    static RULES: [DotRule; 1] = [DotRule {
        exe: MAIN_EXE,
        names: &[".config", ".local", ".cache", ".git"],
    }];
    let mut fx = machine();
    for name in [".config", ".local", ".cache", ".git", ".cargo"] {
        dot_dir(&mut fx, name);
    }
    let mut world = World::new(fx);
    add_exe(&mut world, "cargo.exe");
    let world = world.ready();
    assert!(world.run(&FsDotfiles::with_rules(&RULES)).is_empty());
    assert!(world.dotfiles().is_empty());
}

/// §5.2 (3): the profile folder itself, and anything that is not directly in it, is never a
/// candidate; a dot-folder that is a junction is not offered (nor followed).
#[test]
fn the_profile_and_links_are_never_offered() {
    let mut fx = machine();
    let link = dot_dir(&mut fx, ".appmain");
    fx.set_reparse_tag(&link, 0xA000_0003);
    fx.add_dir(&format!(r"{PROFILE}\Documents\.appmain"));
    let world = World::new(fx).ready();
    let recording = Recording::new(&world.fixture);
    let found = world.run_with(&FsDotfiles::default(), &recording);
    assert!(found.is_empty(), "{:#?}", spots(&found));
    assert!(
        recording
            .touching(&link)
            .iter()
            .all(|(call, _)| *call == "metadata"),
        "{:?}",
        recording.touching(&link)
    );
}

/// The exe-set name world for one secret: the app ships `<name>.exe`, and the profile holds the
/// secrets store and, as a control, the app's own `.appmain`.
fn secret_by_exe(secret: &str) {
    let mut fx = machine();
    let store = format!(r"{PROFILE}\{secret}");
    fx.add_dir(&store);
    fx.add_file(&format!(r"{store}\id_rsa"), 10);
    dot_dir(&mut fx, ".appmain");
    let mut world = World::new(fx);
    add_exe(&mut world, &format!("{}.exe", &secret[1..]));
    let found = world.ready().dotfiles();
    assert_eq!(spots(&found), [APP_DOT], "{secret}");
}

/// The made-up-rule world for one secret: a rule of the app names the secrets store and, as a
/// control, `.appmain-extra`.
fn secret_by_rule(secret: &'static str, rules: &'static [DotRule]) {
    assert!(rules[0].names.contains(&secret));
    let mut fx = machine();
    let store = format!(r"{PROFILE}\{secret}");
    fx.add_dir(&store);
    fx.add_file(&format!(r"{store}\token"), 10);
    let extra = dot_dir(&mut fx, ".appmain-extra");
    let world = World::new(fx).ready();
    let found = world.run(&FsDotfiles::with_rules(rules));
    assert_eq!(spots(&found), [extra], "{secret}");
}

macro_rules! secret_tests {
    ($($by_exe:ident, $by_rule:ident, $name:literal;)*) => {
        $(
            #[test]
            fn $by_exe() {
                secret_by_exe($name);
            }

            #[test]
            fn $by_rule() {
                static RULES: [DotRule; 1] = [DotRule {
                    exe: MAIN_EXE,
                    names: &[$name, ".appmain-extra"],
                }];
                secret_by_rule($name, &RULES);
            }
        )*

        /// The tests above cover exactly the secrets stores of §5.10.
        #[test]
        fn every_secret_has_its_two_tests() {
            let mut names = vec![$($name),*];
            names.sort_unstable();
            let mut want = SECRET_DOTFILES.to_vec();
            want.sort_unstable();
            assert_eq!(names, want);
        }
    };
}

// Plan test: FS-DOTFILES never names a secrets store, one test per name, by exe-set name and by a
// made-up rule.
secret_tests! {
    never_ssh_by_exe, never_ssh_by_rule, ".ssh";
    never_gnupg_by_exe, never_gnupg_by_rule, ".gnupg";
    never_aws_by_exe, never_aws_by_rule, ".aws";
    never_azure_by_exe, never_azure_by_rule, ".azure";
    never_kube_by_exe, never_kube_by_rule, ".kube";
    never_docker_by_exe, never_docker_by_rule, ".docker";
    never_gitconfig_by_exe, never_gitconfig_by_rule, ".gitconfig";
    never_git_credentials_by_exe, never_git_credentials_by_rule, ".git-credentials";
    never_npmrc_by_exe, never_npmrc_by_rule, ".npmrc";
    never_pypirc_by_exe, never_pypirc_by_rule, ".pypirc";
    never_netrc_by_exe, never_netrc_by_rule, ".netrc";
}

/// A secrets store in another spelling (upper case) is not offered either.
#[test]
fn a_secret_in_other_case_is_not_offered() {
    static RULES: [DotRule; 1] = [DotRule {
        exe: MAIN_EXE,
        names: &[".SSH", ".Aws"],
    }];
    let mut fx = machine();
    dot_dir(&mut fx, ".SSH");
    dot_dir(&mut fx, ".Aws");
    let mut world = World::new(fx);
    add_exe(&mut world, "SSH.exe");
    let world = world.ready();
    assert!(world.dotfiles().is_empty());
    assert!(world.run(&FsDotfiles::with_rules(&RULES)).is_empty());
}
