//! The shipped VS Code and VS Code Insiders packs never touch each other's folders
//! (vm/truth/labels/vscode.json: `Roaming\Code` and `~\.vscode` are user data; the Insiders build
//! keeps its own `Code - Insiders` and `~\.vscode-insiders`).

use purge_guard::canon::{GuardEnv, canon_path};
use purge_guard::prefix::{self, Relation};
use purge_kb::{Template, Values};
use purge_model::{Band, Blocker, Category};

use crate::world::*;

const STABLE: &str = "Microsoft Visual Studio Code";
const INSIDERS: &str = "Microsoft Visual Studio Code - Insiders";

fn stable_paths() -> Vec<String> {
    vec![
        format!(r"{ROAMING}\Code\User\settings.json"),
        format!(r"{ROAMING}\Code\Backups\1700000000000"),
        format!(r"{PROFILE}\.vscode\extensions"),
    ]
}

fn insiders_paths() -> Vec<String> {
    vec![
        format!(r"{ROAMING}\Code - Insiders\User\settings.json"),
        format!(r"{ROAMING}\Code - Insiders\Backups\1700000000000"),
        format!(r"{PROFILE}\.vscode-insiders\extensions"),
        format!(r"{ROAMING}\Code - Insiders"),
    ]
}

fn vscode_machine() -> purge_source::fixture::FixtureBuilder {
    let mut fx = machine();
    for path in stable_paths().into_iter().chain(insiders_paths()) {
        fx = fx.file(&format!(r"{path}\x"), 10);
    }
    fx.file(&format!(r"{ROAMING}\Code\Cache\data_0"), 10)
}

fn rows(paths: &[String]) -> Vec<purge_model::Candidate> {
    paths
        .iter()
        .map(|p| safe_path("FS-APPDATA", p, Category::AppData))
        .collect()
}

fn marked(c: &purge_model::Candidate) -> bool {
    c.blockers.contains(&Blocker::UserData) && c.category == Category::UserData
}

/// Each pack marks its own build's user data and leaves the other build's rows exactly as they
/// were, in both directions; a cache row of the build stays Safe.
#[test]
fn the_vscode_pack_does_not_touch_insiders_folders_and_the_other_way_round() {
    for (name, own, foreign) in [
        (STABLE, stable_paths(), insiders_paths()),
        (
            "Microsoft Visual Studio Code (User)",
            stable_paths(),
            insiders_paths(),
        ),
        (INSIDERS, insiders_paths(), stable_paths()),
    ] {
        let fp = app(name, &["Microsoft Corporation"], &[]);
        let world = World::new(vscode_machine().build(), fp, Some(shipped()));
        assert!(world.x_kb().is_empty(), "the VS Code packs add no rows");
        let cache = format!(r"{ROAMING}\Code\Cache");
        let mut before = rows(&own);
        before.extend(rows(&foreign));
        before.push(safe_path("FS-APPDATA", &cache, Category::Cache));
        let after = world.settled(before.clone());
        for path in &own {
            let c = at(&after, path).unwrap();
            assert!(marked(c), "{name}: {path} {c:#?}");
            assert_ne!(band(c), Band::Safe, "{name}: {path}");
        }
        for path in &foreign {
            let c = at(&after, path).unwrap();
            let was = at(&before, path).unwrap();
            assert_eq!(c, was, "{name} changed {path}");
        }
        assert_eq!(band(at(&after, &cache).unwrap()), Band::Safe, "{name}");
    }
}

/// The two packs apply to their own build only, and an update entry named after VS Code applies to
/// neither.
#[test]
fn each_vscode_pack_applies_to_its_own_build() {
    let set = shipped();
    let stable = set.get("vscode").unwrap();
    let insiders = set.get("vscode-insiders").unwrap();
    let ms = ["Microsoft Corporation"];
    for (name, s, i) in [
        (STABLE, true, false),
        ("Microsoft Visual Studio Code (User)", true, false),
        (INSIDERS, false, true),
        (
            "Microsoft Visual Studio Code - Insiders (User)",
            false,
            true,
        ),
        (
            "Update for Microsoft Visual Studio Code (KB5068861)",
            false,
            false,
        ),
        ("Microsoft Visual Studio Code Helper", false, false),
    ] {
        let fp = app(name, &ms, &[]);
        assert_eq!(purge_scan::x_kb::applies(stable, &fp), s, "{name}");
        assert_eq!(purge_scan::x_kb::applies(insiders, &fp), i, "{name}");
    }
    // Not Microsoft's: neither.
    assert!(!purge_scan::x_kb::applies(
        stable,
        &app(STABLE, &["Somebody"], &[])
    ));
}

/// No location of one pack is the same as, inside or above a location of the other.
#[test]
fn no_location_of_one_vscode_pack_meets_the_others() {
    let set = shipped();
    let env = GuardEnv::sample();
    let places = |id: &str| -> Vec<String> {
        let pack = set.get(id).unwrap();
        let templates: Vec<&Template> = pack
            .leftovers
            .iter()
            .map(|r| &r.at)
            .chain(&pack.parent_if_empty)
            .chain(&pack.protect)
            .chain(&pack.user_data)
            .collect();
        templates
            .into_iter()
            .map(|t| {
                let text = t.expand(&Values::samples(), Some("x")).unwrap();
                canon_path(&text, &env, Some(GuardEnv::SAMPLE_SID))
                    .unwrap()
                    .path
            })
            .collect()
    };
    let stable = places("vscode");
    let insiders = places("vscode-insiders");
    assert!(!stable.is_empty() && !insiders.is_empty());
    for a in &stable {
        for b in &insiders {
            assert_eq!(prefix::relation(a, b), Relation::Unrelated, "{a} / {b}");
        }
    }
}
