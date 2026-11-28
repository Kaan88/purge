//! Every file under `kb/packs` is compiled in and passes the lint, so a bad pack fails CI
//! (docs/M4_PLAN.md §4.2 package 3). Also the load-path half of I6 and I10: the crate reads nothing at
//! run time.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use purge_guard::canon::GuardEnv;
use purge_guard::deny::DenyList;
use purge_kb::{PackSet, SHIPPED, lint_json};

fn packs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kb/packs")
}

#[test]
fn every_pack_file_is_shipped_and_every_shipped_pack_is_a_file() {
    let on_disk: BTreeSet<String> = std::fs::read_dir(packs_dir())
        .expect("kb/packs")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|name| name != "README.md")
        .collect();
    for name in &on_disk {
        assert!(
            name.ends_with(".json"),
            "kb/packs holds {name}, which is not a pack (only *.json and README.md belong there)"
        );
    }
    let shipped: BTreeSet<String> = SHIPPED.iter().map(|p| p.file.to_owned()).collect();
    assert_eq!(
        on_disk, shipped,
        "kb/packs and purge_kb::SHIPPED (crates/purge-kb/src/shipped.rs) must list the same files"
    );
    let mut names: Vec<&str> = SHIPPED.iter().map(|p| p.file).collect();
    let sorted = {
        let mut s = names.clone();
        s.sort_unstable();
        s
    };
    assert_eq!(names, sorted, "SHIPPED is in file-name order");
    names.dedup();
    assert_eq!(names.len(), SHIPPED.len());
}

#[test]
fn every_pack_file_passes_the_lint() {
    let deny = DenyList::compile(&GuardEnv::sample());
    for shipped in SHIPPED {
        let on_disk = std::fs::read_to_string(packs_dir().join(shipped.file)).expect("pack file");
        assert_eq!(
            on_disk.replace("\r\n", "\n"),
            shipped.json.replace("\r\n", "\n"),
            "{}: the compiled-in text is the file's",
            shipped.file
        );
        if let Err(errors) = lint_json(shipped.json, &deny) {
            panic!("{}: {errors:?}", shipped.file);
        }
    }
}

#[test]
fn the_shipped_set_loads() {
    let set = PackSet::shipped().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(set.len(), SHIPPED.len());
    for pack in set.packs() {
        assert!(set.get(&pack.id).is_some());
        assert!(pack.max_weight <= purge_kb::MAX_PACK_WEIGHT);
    }
}

#[test]
fn a_compiled_set_refuses_a_pack_that_fails_the_lint_or_repeats_an_id() {
    const GOOD: &str = r#"{"id":"a-pack","version":1,"title":"A","match":[{"program":"A","arp_name":"Alpha*"}],"leftovers":[{"at":"%APPDATA%\\Alpha"}],"max_weight":4}"#;
    const BAD: &str = r#"{"id":"b-pack","version":1,"title":"B","match":[{"program":"B","arp_name":"Beta*"}],"leftovers":[{"at":"%APPDATA%\\Microsoft\\Protect"}],"max_weight":4}"#;
    static OK: [purge_kb::ShippedPack; 1] = [purge_kb::ShippedPack {
        file: "a.json",
        json: GOOD,
    }];
    static FAILS: [purge_kb::ShippedPack; 2] = [
        purge_kb::ShippedPack {
            file: "a.json",
            json: GOOD,
        },
        purge_kb::ShippedPack {
            file: "b.json",
            json: BAD,
        },
    ];
    static TWICE: [purge_kb::ShippedPack; 2] = [
        purge_kb::ShippedPack {
            file: "a.json",
            json: GOOD,
        },
        purge_kb::ShippedPack {
            file: "a2.json",
            json: GOOD,
        },
    ];
    let set = PackSet::compiled(&OK).unwrap();
    assert_eq!(set.get("a-pack").map(|p| p.version), Some(1));
    assert!(matches!(
        PackSet::compiled(&FAILS),
        Err(purge_kb::PackSetError::Lint { file: "b.json", .. })
    ));
    assert!(matches!(
        PackSet::compiled(&TWICE),
        Err(purge_kb::PackSetError::DuplicateId {
            file: "a2.json",
            ..
        })
    ));
}

/// I6 and I10: raising rules load only from the compiled-in set, and the broker (which links this
/// crate) reads no user-writable file through it. The crate does no I/O at all: its sources name no
/// file, directory, environment, process or network API, and `include_str!` appears only in the
/// table of shipped packs.
#[test]
fn the_crate_reads_nothing_at_run_time() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    const FORBIDDEN: [&str; 12] = [
        "std::fs",
        "fs::",
        "File::",
        "OpenOptions",
        "read_dir",
        "read_to_string",
        "std::env",
        "env::var",
        "std::process",
        "std::net",
        "std::io",
        "PURGE_KB_DIR",
    ];
    let mut files = 0;
    for entry in std::fs::read_dir(&src).expect("src") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        files += 1;
        let text = std::fs::read_to_string(&path).expect("source");
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        for word in FORBIDDEN {
            assert!(!text.contains(word), "{name} names {word}");
        }
        if name != "shipped.rs" {
            assert!(
                !text.contains("include_str!(") && !text.contains("include_bytes!("),
                "{name} embeds data; packs are embedded in shipped.rs only"
            );
        }
    }
    assert!(files >= 5, "found {files} source files");

    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let deps = manifest
        .split("[dependencies]")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .unwrap_or("");
    let names: Vec<&str> = deps
        .lines()
        .filter_map(|l| l.split(['.', '=', ' ']).next())
        .filter(|n| !n.trim().is_empty())
        .collect();
    assert_eq!(
        names,
        [
            "purge-model",
            "purge-guard",
            "serde",
            "serde_json",
            "thiserror"
        ],
        "purge-kb depends on purge-model and purge-guard only (docs/M4_PLAN.md §4.2 package 3)"
    );
}
