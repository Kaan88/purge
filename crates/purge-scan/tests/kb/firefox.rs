//! The shipped Mozilla Firefox pack (`kb/packs/mozilla-firefox.json`) on a Firefox machine after the
//! uninstall (vm/truth/frozen/firefox: `ProgramData\Mozilla-<guid>` is a leftover, `Roaming\Mozilla`
//! user data).

use purge_model::{Action, Band, Blocker, Category, EvidenceKind, Target};

use crate::world::*;

fn world() -> World {
    World::new(firefox_machine().build(), firefox(), Some(shipped()))
}

/// The pack names only the update folder of the install hash the harvest kept, and the update root
/// and its `updates` folder only as delete-if-empty containers. Another install's update folder
/// (Firefox ESR's, say) is never named; without a harvested hash no update folder is.
#[test]
fn the_mozilla_rules_attribute_only_the_harvested_install_hashs_updates() {
    let found = world().x_kb();
    let ours = at(&found, &updates_of(HASH)).unwrap_or_else(|| panic!("{:#?}", spots(&found)));
    assert_eq!(ours.action, Action::Quarantine);
    assert!(
        ours.evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::KnowledgeRule
                && e.detail.get("pack") == Some("mozilla-firefox"))
    );
    assert!(
        at(&found, &updates_of(OTHER_HASH)).is_none(),
        "{:#?}",
        spots(&found)
    );
    for container in [updates(), MOZ_UPDATE_ROOT.to_owned()] {
        let c = at(&found, &container).unwrap_or_else(|| panic!("{container}"));
        assert_eq!(c.action, Action::RemoveDirIfEmpty, "{container}");
    }
    assert_eq!(found.len(), 3, "{:#?}", spots(&found));

    // The other install's hash alone: only its folder.
    let other = World::new(
        firefox_machine().build(),
        app(
            "Mozilla Firefox ESR (x64 en-US)",
            &["Mozilla"],
            &[OTHER_HASH],
        ),
        Some(shipped()),
    )
    .x_kb();
    assert!(at(&other, &updates_of(OTHER_HASH)).is_some());
    assert!(at(&other, &updates_of(HASH)).is_none());

    // No hash harvested: no update folder of any install.
    let none = World::new(
        firefox_machine().build(),
        app("Mozilla Firefox (x64 en-US)", &["Mozilla"], &[]),
        Some(shipped()),
    )
    .x_kb();
    assert!(
        none.iter().all(|c| c.action == Action::RemoveDirIfEmpty),
        "{:#?}",
        spots(&none)
    );
}

/// `profiles.ini` and `installs.ini` are kept by default while a profile directory stays: a row of
/// any scanner on either is unticked user data (never Safe, never ticked in any mode), as are the
/// profiles and the whole profile store. They are not Blocked (Fable review F1): a user who ticks
/// the profiles must be able to tick the two files that point at them too, or the next Firefox
/// install reads a `profiles.ini` naming folders that are gone and loads no profile. With no
/// profile directory left the two files are the same unticked user data, still the user's choice.
#[test]
fn profiles_ini_is_kept_while_a_profile_directory_stays() {
    let profile = format!(r"{}\Profiles\abcd1234.default-release", ff_roaming());
    let ini = |file: &str| format!(r"{}\{file}", ff_roaming());
    let rows = || {
        vec![
            safe_path("FS-APPDATA", &ini("profiles.ini"), Category::AppData),
            safe_path("FS-APPDATA", &ini("installs.ini"), Category::AppData),
            safe_path("FS-APPDATA", &ff_roaming(), Category::AppData),
            safe_path("FS-APPDATA", &profile, Category::AppData),
        ]
    };
    let kept_unticked = |after: &[purge_model::Candidate], path: &str, what: &str| {
        let c = at(after, path).unwrap_or_else(|| panic!("{what} {path}: {:#?}", spots(after)));
        assert_eq!(c.category, Category::UserData, "{what} {path}");
        assert!(c.blockers.contains(&Blocker::UserData), "{what} {path}");
        assert!(
            !c.blockers
                .iter()
                .any(|b| matches!(b, Blocker::DenyListed { .. })),
            "{what} {path}: {c:#?}"
        );
        assert_eq!(band(c), Band::Likely, "{what} {path}: {c:#?}");
        for (mode, verify_gone) in every_situation() {
            let (band, ticked) = decided(c, mode, verify_gone);
            assert_ne!(band, Band::Safe, "{what} {path} {mode:?}");
            assert_ne!(band, Band::Blocked, "{what} {path} {mode:?}");
            assert!(!ticked, "{what} {path} {mode:?}");
        }
    };

    // A profile directory stays.
    let after = world().settled(rows());
    for path in [
        ini("profiles.ini"),
        ini("installs.ini"),
        ff_roaming(),
        profile.clone(),
    ] {
        kept_unticked(&after, &path, "with a profile");
    }

    // No profile directory left: the two files are still unticked user data, not Blocked.
    let bare = machine()
        .file(&ini("profiles.ini"), 100)
        .file(&ini("installs.ini"), 100)
        .build();
    let after = World::new(bare, firefox(), Some(shipped())).settled(rows());
    for file in ["profiles.ini", "installs.ini"] {
        kept_unticked(&after, &ini(file), "without a profile");
    }
}

/// The whole catalog on the Firefox machine, as the pipeline runs it: one row on this install's
/// update folder (FS-APPDATA finds it by the hash; the pack adds no second row), none on the other
/// install's; nothing in the profile store is Safe or ticked; no pack row is.
#[test]
fn the_catalog_with_the_pack() {
    let world = world();
    let all = world.catalog();
    let on = |path: &str| {
        all.iter()
            .filter(
                |c| matches!(&c.target, Target::Path { path: p } if p.eq_ignore_ascii_case(path)),
            )
            .count()
    };
    assert_eq!(on(&updates_of(HASH)), 1, "{:#?}", spots(&all));
    assert!(
        all.iter().all(|c| c.scanner != "X-KB"
            || !matches!(&c.target, Target::Path { path } if path.eq_ignore_ascii_case(&updates_of(OTHER_HASH)))),
        "{:#?}",
        spots(&all)
    );
    for c in &all {
        let in_profiles = matches!(&c.target, Target::Path { path }
            if purge_guard::prefix::is_same_or_inside(path, &ff_roaming()));
        let kb = c
            .evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::KnowledgeRule);
        if in_profiles || kb {
            for (mode, verify_gone) in every_situation() {
                let (band, ticked) = decided(c, mode, verify_gone);
                assert_ne!(band, Band::Safe, "{mode:?} {c:#?}");
                assert!(!ticked, "{mode:?} {c:#?}");
            }
        }
    }
}

/// Thunderbird is not Firefox: the pack adds, marks and blocks nothing for it.
#[test]
fn the_firefox_pack_does_nothing_for_thunderbird() {
    let tb = app("Mozilla Thunderbird (x64 en-US)", &["Mozilla"], &[HASH]);
    let world = World::new(firefox_machine().build(), tb, Some(shipped()));
    assert!(world.x_kb().is_empty());
    let rows = vec![safe_path(
        "FS-APPDATA",
        &format!(r"{}\profiles.ini", ff_roaming()),
        Category::AppData,
    )];
    assert_eq!(world.settled(rows.clone()), rows);
}
