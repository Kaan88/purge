//! What a pack can and cannot do, with packs made for the tests (compiled and linted as the shipped
//! ones are).

use purge_model::{Action, Band, Blocker, Category, EvidenceKind, Origin, Target, Tier};

use crate::world::*;

/// A pack of the app "Alpha (x64)" by "Alpha Ltd": a leftover folder and key, a delete-if-empty
/// parent, user data and a protected place.
pub const ALPHA: &str = r#"{
  "id": "alpha", "version": 2, "title": "Alpha",
  "match": [{ "program": "Alpha", "arp_name": "Alpha (*)", "publisher": ["Alpha Ltd"] }],
  "leftovers": [
    { "at": "%LOCALAPPDATA%\\Alpha\\Cache" },
    { "at": "%PROGRAMDATA%\\Alpha\\updates\\{install_hash}" },
    { "at": "HKCU\\Software\\Alpha" },
    { "at": "HKLM\\SOFTWARE\\Alpha", "value": "Installed" }
  ],
  "parent_if_empty": ["%PROGRAMDATA%\\Alpha"],
  "user_data": ["%APPDATA%\\Alpha\\Notes"],
  "protect": ["%APPDATA%\\Alpha\\Keys"],
  "max_weight": 4
}"#;

pub const ALPHA_HASH: &str = "0123456789ABCDEF";

pub fn alpha() -> purge_model::Fingerprint {
    app("Alpha (x64)", &["Alpha Ltd"], &[ALPHA_HASH])
}

pub fn alpha_machine() -> purge_source::fixture::FixtureBuilder {
    machine()
        .file(&format!(r"{LOCAL}\Alpha\Cache\blob"), 10)
        .file(
            &format!(r"C:\ProgramData\Alpha\updates\{ALPHA_HASH}\update.status"),
            10,
        )
        .file(
            r"C:\ProgramData\Alpha\updates\FEDCBA9876543210\update.status",
            10,
        )
        .file(&format!(r"{ROAMING}\Alpha\Notes\todo.txt"), 10)
        .file(&format!(r"{ROAMING}\Alpha\Keys\id.key"), 10)
        .file(&format!(r"{ROAMING}\Alpha\settings.ini"), 10)
        .sz(&format!(r"HKU\{SID}\Software\Alpha"), "Theme", "dark")
        .sz(r"HKLM\SOFTWARE\Alpha", "Installed", "1")
        .sz(r"HKLM\SOFTWARE\Alpha", "Other", "kept")
}

fn alpha_world() -> World {
    World::new(alpha_machine().build(), alpha(), Some(packs(&[ALPHA])))
}

/// The positive case: each leftover that exists is an X-KB row with the pack's knowledge rule (Tier
/// B, the pack's id and version), as a signature; the parent is delete-if-empty; only the harvested
/// install hash's folder is named.
#[test]
fn a_pack_that_applies_offers_its_leftovers_as_knowledge_rules() {
    let found = alpha_world().x_kb();
    let cache = format!(r"{LOCAL}\Alpha\Cache");
    let ours = format!(r"C:\ProgramData\Alpha\updates\{ALPHA_HASH}");
    let user_key = format!(r"HKU\{SID}\Software\Alpha");
    for want in [
        cache.as_str(),
        ours.as_str(),
        user_key.as_str(),
        r"C:\ProgramData\Alpha",
    ] {
        assert!(at(&found, want).is_some(), "{want}: {:#?}", spots(&found));
    }
    assert!(
        at(&found, r"C:\ProgramData\Alpha\updates\FEDCBA9876543210").is_none(),
        "another install's folder: {:#?}",
        spots(&found)
    );
    let value = found
        .iter()
        .find(|c| matches!(&c.target, Target::RegValue { path, name } if path == r"HKLM\SOFTWARE\Alpha" && name == "Installed"))
        .unwrap_or_else(|| panic!("{:#?}", spots(&found)));
    assert_eq!(value.action, Action::DeleteValue);
    assert_eq!(found.len(), 5, "{:#?}", spots(&found));
    for c in &found {
        assert_eq!(c.origin, Origin::Signature, "{:?}", c.target);
        let kr: Vec<_> = c
            .evidence
            .iter()
            .filter(|e| e.kind == EvidenceKind::KnowledgeRule)
            .collect();
        assert_eq!(kr.len(), 1, "{c:#?}");
        assert_eq!(kr[0].tier, Tier::B);
        assert!(kr[0].weight <= 4);
        assert_eq!(kr[0].detail.get("pack"), Some("alpha"));
        assert_eq!(kr[0].detail.get("pack_version"), Some("2"));
        // Nothing else positive: the pack is the only reason.
        assert!(
            c.evidence
                .iter()
                .all(|e| e.kind == EvidenceKind::KnowledgeRule || e.weight <= 0),
            "{c:#?}"
        );
    }
    let parent = at(&found, r"C:\ProgramData\Alpha").unwrap();
    assert_eq!(parent.action, Action::RemoveDirIfEmpty);
    assert_eq!(at(&found, &cache).unwrap().action, Action::Quarantine);
    assert_eq!(at(&found, &user_key).unwrap().action, Action::DeleteKey);
    // The why-line names the pack.
    let lines = purge_policy::explain::render(at(&found, &cache).unwrap(), Band::Likely, &[]);
    assert!(
        lines.iter().any(|l| l.contains("knowledge pack alpha v2")),
        "{lines:?}"
    );
}

/// A pack whose `match` fails adds nothing, marks nothing and blocks nothing: wrong name, wrong
/// publisher, no publisher recorded.
#[test]
fn a_pack_whose_match_fails_adds_nothing() {
    for fp in [
        app("Alphabet (x64)", &["Alpha Ltd"], &[ALPHA_HASH]),
        app("Alpha (x64)", &["Beta Ltd"], &[ALPHA_HASH]),
        app("Alpha (x64)", &[], &[ALPHA_HASH]),
        app("Alpha", &["Alpha Ltd"], &[ALPHA_HASH]),
    ] {
        let name = fp.app.display_name.clone();
        let world = World::new(alpha_machine().build(), fp, Some(packs(&[ALPHA])));
        assert!(world.x_kb().is_empty(), "{name}");
        let notes = safe_path(
            "FS-APPDATA",
            &format!(r"{ROAMING}\Alpha\Notes"),
            Category::AppData,
        );
        let keys = safe_path(
            "FS-APPDATA",
            &format!(r"{ROAMING}\Alpha\Keys"),
            Category::AppData,
        );
        let before = vec![notes, keys];
        let after = world.settled(before.clone());
        assert_eq!(after, before, "{name}");
    }
    // And without packs at all, nothing either.
    let world = World::new(alpha_machine().build(), alpha(), None);
    assert!(world.x_kb().is_empty());
}

/// I6: no pack rule yields Safe or a preselected row, in any mode, for any target scope, whether
/// the app is machine-wide or per-user.
#[test]
fn no_pack_rule_is_safe_or_ticked_in_any_mode() {
    for (fp, machine_wide) in [(alpha(), true), (per_user(alpha()), false)] {
        let world = World::new(alpha_machine().build(), fp, Some(packs(&[ALPHA])));
        let found = world.x_kb();
        assert!(!found.is_empty());
        for c in &found {
            for (mode, verify_gone) in every_situation() {
                let (band, ticked) = decided(c, mode, verify_gone);
                assert_ne!(band, Band::Safe, "{mode:?} {c:#?}");
                assert!(!ticked, "{mode:?} {c:#?}");
            }
        }
        // In post mode after a passed verify-gone the leftovers of a machine-wide app are shown:
        // Likely (I5, unticked).
        if !machine_wide {
            continue;
        }
        for c in found
            .iter()
            .filter(|c| c.action != Action::RemoveDirIfEmpty)
        {
            assert_eq!(band(c), Band::Likely, "{c:#?}");
        }
    }
}

/// I8: a `user_data` rule turns an otherwise Safe cache row of another scanner into unticked user
/// data, at the place, inside it, and on a folder that contains it; a sibling stays Safe.
#[test]
fn a_user_data_rule_turns_a_safe_cache_row_into_unticked_user_data() {
    let world = alpha_world();
    let notes = format!(r"{ROAMING}\Alpha\Notes");
    let rows = vec![
        safe_path("FS-APPDATA", &notes, Category::Cache),
        safe_path("FS-APPDATA", &format!(r"{notes}\todo.txt"), Category::Cache),
        safe_path("FS-APPDATA", &format!(r"{ROAMING}\Alpha"), Category::Cache),
        safe_path(
            "FS-APPDATA",
            &format!(r"{ROAMING}\Alpha\settings.ini"),
            Category::Cache,
        ),
    ];
    for c in &rows {
        assert_eq!(band(c), Band::Safe, "the control: {c:#?}");
    }
    let after = world.settled(rows);
    for path in [
        notes.clone(),
        format!(r"{notes}\todo.txt"),
        format!(r"{ROAMING}\Alpha"),
    ] {
        let c = at(&after, &path).unwrap_or_else(|| panic!("{path}"));
        assert_eq!(c.category, Category::UserData, "{path}");
        assert!(c.blockers.contains(&Blocker::UserData), "{path}");
        for (mode, verify_gone) in every_situation() {
            let (band, ticked) = decided(c, mode, verify_gone);
            assert_ne!(band, Band::Safe, "{path} {mode:?}");
            assert!(!ticked, "{path} {mode:?}");
        }
        assert_eq!(band(c), Band::Likely, "shown, unticked: {path}");
    }
    let sibling = at(&after, &format!(r"{ROAMING}\Alpha\settings.ini")).unwrap();
    assert_eq!(band(sibling), Band::Safe, "{sibling:#?}");
}

/// A `protect` rule blocks a row of any scanner at or inside the place; a folder that contains it
/// is left to the user (unticked user data), and a delete-if-empty one is not changed.
#[test]
fn a_protect_rule_blocks() {
    let world = alpha_world();
    let keys = format!(r"{ROAMING}\Alpha\Keys");
    let parent = format!(r"{ROAMING}\Alpha");
    let rows = vec![
        safe_path("FS-APPDATA", &keys, Category::AppData),
        safe_path("REF-ANY", &format!(r"{keys}\id.key"), Category::AppData),
        safe_path("FS-APPDATA", &parent, Category::AppData),
    ];
    let after = world.settled(rows);
    for path in [keys.clone(), format!(r"{keys}\id.key")] {
        let c = at(&after, &path).unwrap();
        assert!(
            c.blockers.contains(&Blocker::DenyListed {
                rule: "pack:alpha".into()
            }),
            "{c:#?}"
        );
        assert_eq!(band(c), Band::Blocked, "{path}");
        assert_eq!(
            purge_policy::explain::blocker_line(&c.blockers[0]),
            "Kept: knowledge pack alpha protects this location"
        );
    }
    let whole = at(&after, &parent).unwrap();
    assert!(whole.blockers.contains(&Blocker::UserData), "{whole:#?}");
    assert_ne!(band(whole), Band::Safe);
    // A delete-if-empty container of the protected place is not touched: it cannot go while the
    // place is in it.
    let mut empty_parent = safe_path("FS-VENDORPARENT", &parent, Category::AppData);
    empty_parent.action = Action::RemoveDirIfEmpty;
    let after = world.settled(vec![empty_parent.clone()]);
    assert_eq!(at(&after, &parent), Some(&empty_parent));
}

/// A pack adds rows; it never changes another scanner's: an X-KB row on a target another scanner
/// already has is dropped, and the other row is left exactly as it was (no Signature origin, no
/// knowledge rule merged into it).
#[test]
fn a_pack_never_changes_another_scanners_row() {
    let world = alpha_world();
    let cache = format!(r"{LOCAL}\Alpha\Cache");
    let theirs = safe_path("FS-APPDATA", &cache, Category::Cache);
    let after = world.settled(vec![theirs.clone()]);
    let rows: Vec<_> = after
        .iter()
        .filter(|c| matches!(&c.target, Target::Path { path } if path.eq_ignore_ascii_case(&cache)))
        .collect();
    assert_eq!(rows, [&theirs], "{:#?}", spots(&after));
    assert_eq!(band(rows[0]), Band::Safe);
    // The pack's other rows stay.
    assert!(after.iter().any(|c| c.scanner == "X-KB"));
}
