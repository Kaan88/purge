//! X-SQUIRREL: Squirrel's `Update.exe`, `packages\` and `SquirrelSetup.log` in the app's own root,
//! electron-builder's `<name>-updater` cache and `appId` key, each only by the fingerprint.

use purge_model::{
    Action, AnchorKind, Band, Blocker, Category, EvidenceKind, ScanMode, SourceTrust, Target, Tier,
};
use purge_policy::band::{TargetScope, effective_tier};
use purge_source::fixture::Fixture;

use crate::world::*;

/// The Squirrel app's root, directly in `%LOCALAPPDATA%`.
pub const CHATTY: &str = r"C:\Users\tester\AppData\Local\Chatty";
/// electron-builder's `appId` GUID of the app.
pub const APP_GUID: &str = "1f0e7a6c-9d8b-4c2a-8e3f-5b6a7c8d9e0f";

pub fn update_exe() -> String {
    format!(r"{CHATTY}\Update.exe")
}
pub fn packages() -> String {
    format!(r"{CHATTY}\packages")
}
pub fn setup_log() -> String {
    format!(r"{CHATTY}\SquirrelSetup.log")
}
pub fn updater() -> String {
    format!(r"{LOCAL}\chatty-updater")
}
pub fn app_id_key() -> String {
    format!(r"{}\{APP_GUID}", user_software())
}

/// The Squirrel app: per-user, its root `%LOCALAPPDATA%\Chatty`, its uninstaller that root's
/// `Update.exe`, its tokens `chatty` and the `appId` GUID.
pub fn chatty() -> purge_model::Fingerprint {
    let mut fp = per_user_fingerprint(CHATTY, r"app-1.0.0\Chatty.exe");
    fp.uninstallers = vec![update_exe()];
    fp.tokens = vec![token("chatty"), token(APP_GUID)];
    fp
}

/// What Squirrel and electron-builder leave: the three items in the root (`app-1.0.0` is gone), the
/// update cache, the `appId` key.
pub fn left(fx: &mut Fixture) {
    fx.add_dir(CHATTY);
    fx.add_file(&update_exe(), 2_000_000);
    fx.add_dir(&packages());
    fx.add_file(
        &format!(r"{}\Chatty-1.0.0-full.nupkg", packages()),
        90_000_000,
    );
    fx.add_file(&format!(r"{}\RELEASES", packages()), 100);
    fx.add_file(&setup_log(), 4_000);
    fx.add_file(&format!(r"{CHATTY}\.dead"), 0);
    fx.add_dir(&updater());
    fx.add_file(&format!(r"{}\installer.exe", updater()), 80_000_000);
    named(
        fx,
        &app_id_key(),
        "InstallLocation",
        r"C:\Users\tester\AppData\Local\Programs\chatty",
    );
}

fn world() -> World {
    let mut fx = machine();
    left(&mut fx);
    World::with(fx, chatty())
}

/// §5.2 (1), plan test: the three items of the root, each on its own with `InsideInstallRoot` (and
/// `UninstallerArtifact` for the recorded `Update.exe`); the update cache and the `appId` key on the
/// harvested token. Nothing else of the root (`.dead`), never the root itself. Likely, unticked.
#[test]
fn the_squirrel_items_the_cache_and_the_app_id_key() {
    let found = world().squirrel();
    let mut at = spots(&found);
    at.sort();
    let mut want = vec![
        update_exe(),
        packages(),
        setup_log(),
        updater(),
        app_id_key(),
    ];
    want.sort();
    assert_eq!(at, want);
    for path in [update_exe(), packages(), setup_log()] {
        let c = get(&found, &path);
        assert_eq!(c.action, Action::Quarantine);
        assert!(has(c, EvidenceKind::InsideInstallRoot, Tier::A), "{c:#?}");
        assert_eq!(post(c), (Band::Likely, false), "{c:#?}");
    }
    let exe = get(&found, &update_exe());
    assert_eq!(exe.category, Category::AppFiles);
    assert!(has(exe, EvidenceKind::UninstallerArtifact, Tier::A));
    let pkgs = get(&found, &packages());
    assert_eq!(pkgs.category, Category::Cache);
    assert_eq!(pkgs.child_count, Some(2));
    assert_eq!(get(&found, &setup_log()).category, Category::AppData);

    let cache = get(&found, &updater());
    assert_eq!(
        (cache.action, cache.category),
        (Action::Quarantine, Category::Cache)
    );
    assert!(has(cache, EvidenceKind::HarvestedToken, Tier::A));
    let key = get(&found, &app_id_key());
    assert_eq!(
        (key.action, key.category),
        (Action::DeleteKey, Category::Registration)
    );
    assert!(has(key, EvidenceKind::HarvestedToken, Tier::A));
    for c in &found {
        assert_eq!(post(c), (Band::Likely, false), "{c:#?}");
    }
}

/// Plan test: Squirrel's names are matched only inside an InstallRoot of the fingerprint. The same
/// names in another app's Squirrel folder, in `SquirrelTemp`, in a folder called `Update` are never
/// offered.
#[test]
fn squirrel_names_only_under_a_root_of_the_fingerprint() {
    let mut fx = machine();
    left(&mut fx);
    for dir in ["Discord", "Update", "SquirrelTemp"] {
        let dir = format!(r"{LOCAL}\{dir}");
        fx.add_dir(&dir);
        fx.add_file(&format!(r"{dir}\Update.exe"), 10);
        fx.add_dir(&format!(r"{dir}\packages"));
        fx.add_file(&format!(r"{dir}\SquirrelSetup.log"), 10);
    }
    let found = World::with(fx, chatty()).squirrel();
    for c in &found {
        assert!(
            spot(c).starts_with(CHATTY) || spot(c) == updater() || spot(c) == app_id_key(),
            "{c:#?}"
        );
    }
    assert_eq!(found.len(), 5);
}

/// Plan test: an app **named** "Update" (its name and token `Update`, installed elsewhere) makes no
/// `Update` folder, no `Update.exe` and no `update-updater` a match.
#[test]
fn an_app_named_update_matches_no_update_folder() {
    let mut fx = machine();
    left(&mut fx);
    for dir in ["Update", "Discord"] {
        let dir = format!(r"{LOCAL}\{dir}");
        fx.add_dir(&dir);
        fx.add_file(&format!(r"{dir}\Update.exe"), 10);
        fx.add_dir(&format!(r"{dir}\packages"));
    }
    fx.add_dir(&format!(r"{LOCAL}\update-updater"));
    let mut fp = per_user_fingerprint(
        r"C:\Users\tester\AppData\Local\Programs\Update",
        "Update.exe",
    );
    fp.app.display_name = "Update".into();
    fp.identity.names = vec!["Update".into()];
    fp.tokens = vec![token("Update")];
    let found = World::with(fx, fp).squirrel();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// Plan test: an app **installed into** `%LOCALAPPDATA%\Update` gets its own root's items, and
/// another Squirrel app's folder next to it stays out.
#[test]
fn an_app_installed_into_update_gets_only_its_own_root() {
    let mut fx = machine();
    let own = format!(r"{LOCAL}\Update");
    fx.add_dir(&own);
    fx.add_file(&format!(r"{own}\Update.exe"), 10);
    let discord = format!(r"{LOCAL}\Discord");
    fx.add_dir(&discord);
    fx.add_file(&format!(r"{discord}\Update.exe"), 10);
    fx.add_dir(&format!(r"{discord}\packages"));
    let found = World::with(fx, per_user_fingerprint(&own, r"app-2.0\Update.exe")).squirrel();
    assert_eq!(spots(&found), [format!(r"{own}\Update.exe")]);
}

/// A root that is not directly in `%LOCALAPPDATA%` (electron-builder's `Programs\<App>`, Program
/// Files), or holds no `Update.exe` and records none, is not a Squirrel folder: nothing is offered.
#[test]
fn only_squirrel_folders_directly_in_local_app_data() {
    for root in [
        r"C:\Users\tester\AppData\Local\Programs\Chatty",
        r"C:\Program Files\Chatty",
    ] {
        let mut fx = machine();
        fx.add_dir(root);
        fx.add_file(&format!(r"{root}\Update.exe"), 10);
        fx.add_dir(&format!(r"{root}\packages"));
        let found = World::with(fx, per_user_fingerprint(root, "Chatty.exe")).squirrel();
        assert!(found.is_empty(), "{root}: {:#?}", spots(&found));
    }
    // No Update.exe there and none recorded: `packages` and the log are not Squirrel's.
    let mut fx = machine();
    fx.add_dir(CHATTY);
    fx.add_dir(&packages());
    fx.add_file(&setup_log(), 10);
    let found = World::with(fx, per_user_fingerprint(CHATTY, "Chatty.exe")).squirrel();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// An item of the wrong kind or a reparse point is never offered: a folder called `Update.exe`, a
/// file called `packages`, a junction called `packages`.
#[test]
fn wrong_kinds_and_reparse_points_are_not_offered() {
    let mut fx = machine();
    fx.add_dir(CHATTY);
    fx.add_dir(&update_exe());
    fx.add_file(&packages(), 10);
    fx.add_dir(&setup_log());
    let mut fp = chatty();
    fp.tokens.clear();
    let found = World::with(fx, fp.clone()).squirrel();
    assert!(found.is_empty(), "{:#?}", spots(&found));

    let mut fx = machine();
    fx.add_dir(CHATTY);
    fx.add_file(&update_exe(), 10);
    fx.add_dir(&packages());
    fx.set_reparse_tag(&packages(), 0xA000_0003);
    let found = World::with(fx, fp).squirrel();
    assert_eq!(spots(&found), [update_exe()]);
}

/// The update cache and the `appId` key only by a harvested token: a near name, a generic token, a
/// GUID key no token names, a token another app has, and a key with subkeys are not offered.
#[test]
fn cache_and_key_only_by_harvested_token() {
    let other_guid = "2a2a2a2a-0000-4000-8000-000000000002";
    let mut fx = machine();
    left(&mut fx);
    for name in ["chattyx-updater", "my-chatty-updater", "update-updater"] {
        fx.add_dir(&format!(r"{LOCAL}\{name}"));
    }
    named(
        &mut fx,
        &format!(r"{}\{other_guid}", user_software()),
        "InstallLocation",
        "x",
    );
    let mut fp = chatty();
    fp.tokens.push(token("update"));
    let found = World::with(fx.clone(), fp).squirrel();
    assert_eq!(found.len(), 5, "{:#?}", spots(&found));

    // Another installed app has the token: neither the cache nor the key.
    let found = World::with(fx.clone(), chatty())
        .claimed(AnchorKind::Token, "chatty")
        .squirrel();
    assert!(!spots(&found).contains(&updater()), "{:#?}", spots(&found));
    let found = World::with(fx.clone(), chatty())
        .claimed(AnchorKind::Token, APP_GUID)
        .squirrel();
    assert!(
        !spots(&found).contains(&app_id_key()),
        "{:#?}",
        spots(&found)
    );

    // A key with a subkey is not the shape electron-builder writes.
    let mut fx2 = fx.clone();
    fx2.add_key(&format!(r"{}\Sub", app_id_key()));
    let found = World::with(fx2, chatty()).squirrel();
    assert!(!spots(&found).contains(&app_id_key()));

    // Without the exact baseline of this Windows a key gets no token evidence: not offered.
    let mut world = World::with(fx, chatty());
    world.baseline = None;
    let found = world.squirrel();
    assert!(!spots(&found).contains(&app_id_key()));
    assert!(spots(&found).contains(&update_exe()));
}

/// §5.2 (2): another installed app inside the Squirrel root blocks what lies in it, or it is not
/// offered at all.
#[test]
fn another_apps_folder_is_blocked_or_absent() {
    let world = world().other(&packages(), Vec::new());
    let found = world.squirrel();
    assert!(!spots(&found).contains(&packages()), "{:#?}", spots(&found));
    let world = world_other_root();
    let found = world.squirrel();
    for c in found.iter().filter(|c| spot(c).starts_with(CHATTY)) {
        assert!(is_blocked(c) || post(c).0 != Band::Safe, "{c:#?}");
    }
}

fn world_other_root() -> World {
    world().other(CHATTY, Vec::new())
}

/// §5.2 (4) and the uninstall rule: in a forced scan, or before verify-gone passed, the root's items
/// carry `NotGone` and nothing is ticked (`World::check` runs every mode on every item).
#[test]
fn forced_mode_and_not_gone_tick_nothing() {
    let mut world = world();
    world.mode = ScanMode::Forced;
    world.verify_gone = None;
    let found = world.squirrel();
    assert_eq!(found.len(), 5);
    for c in found.iter().filter(|c| spot(c).starts_with(CHATTY)) {
        assert!(c.blockers.contains(&Blocker::NotGone), "{c:#?}");
    }
    for c in &found {
        let d = decision(
            c,
            ScanMode::Forced,
            purge_model::BaselineTrust::Exact,
            false,
        );
        assert_ne!(d.band, Band::Safe);
        assert!(!d.preselected);
    }
}

/// §5.2 (5): a per-user Squirrel app has user-writable evidence only; in an external scan nothing is
/// Safe.
#[test]
fn external_mode_with_user_writable_evidence_is_not_safe() {
    let found = world().squirrel();
    for c in &found {
        assert!(
            c.evidence
                .iter()
                .filter(|e| e.weight > 0)
                .all(|e| e.trust == SourceTrust::UserWritable),
            "{c:#?}"
        );
        let d = decision(
            c,
            ScanMode::External,
            purge_model::BaselineTrust::Exact,
            true,
        );
        assert_ne!(d.band, Band::Safe);
        assert!(!d.preselected);
    }
}

/// §5.2 (8): Rule T. The `appId` key is read from the user's own hive only: no machine target ever
/// comes of it, and the per-user evidence on the user's targets stays below Safe.
#[test]
fn rule_t_no_machine_target_from_the_user_hive() {
    let found = world().squirrel();
    for c in &found {
        assert_eq!(scope_of(c), TargetScope::PerUser, "{c:#?}");
        if let Target::RegKey { path } = &c.target {
            assert!(path.starts_with(&format!(r"HKU\{SID}\")), "{path}");
        }
        for e in c.evidence.iter().filter(|e| e.weight > 0) {
            assert_ne!(effective_tier(e, TargetScope::Machine), Tier::A, "{e:#?}");
        }
    }
}

/// §5.2 (9): hostile roots and tokens (`..`, a device name, an overlong or separator-holding token)
/// give no candidate and no panic.
#[test]
fn hostile_roots_and_tokens_give_nothing() {
    let long = "x".repeat(300);
    let mut fx = machine();
    left(&mut fx);
    let mut fp = chatty();
    fp.roots = vec![
        root(
            &format!(r"{LOCAL}\..\Local\Chatty"),
            SourceTrust::UserWritable,
        ),
        root(&format!(r"{LOCAL}\CON"), SourceTrust::UserWritable),
        root(&format!(r"{LOCAL}\{long}"), SourceTrust::UserWritable),
    ];
    fp.uninstallers.clear();
    fp.tokens = vec![
        token(r"..\chatty"),
        token(&long),
        token("bell\u{7}"),
        token(&format!(r"{APP_GUID}\..")),
        token(""),
    ];
    let found = World::with(fx, fp).squirrel();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}
