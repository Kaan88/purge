//! Safety tests of "Look by name" (M4-EXT-NOFP, docs/M4_PLAN.md F3, package 18 and §5 I1, I2, I4, I9,
//! I10, I11), through the broker's serving loop over the fixture machine of `force_tests`. Nothing is
//! elevated, nothing runs.
//!
//! | Invariant | Test |
//! |---|---|
//! | I4: a scan by name is forced, nothing Safe or ticked | `a_scan_by_name_is_forced_user_writable_and_writes_nothing`, `no_accepted_hostile_row_gets_a_tick` |
//! | I9/I10: every root and fact built from the row is `UserWritable` | the same two |
//! | I10/I12: it writes no fingerprint, and its id never reads one | `a_scan_by_name_is_forced_user_writable_and_writes_nothing`, `a_by_name_id_never_has_a_stored_fingerprint` |
//! | I1/I2/I11: a made-up folder is refused as a folder scan refuses it, before any scan | `every_refused_row_is_refused_by_its_code_before_any_scan` |
//! | I11: an installed program, by id or by name, is never looked up by name | the same |
//! | The DTO refuses overlong and odd strings | `the_dto_refuses_overlong_and_odd_rows` |
//! | A program with a record is scanned from the record | `a_program_with_a_record_is_scanned_from_its_record` |
//! | Another account's id is `gone` | `another_accounts_program_is_gone` |

use purge_engine::pipeline::{OWN_UNINSTALL_KEY, is_removed_id};
use purge_model::{ProgramId, ScanMode, SourceTrust, Target, View};
use purge_source::fixture::Fixture;
use purge_source::types::RegData;
use serde_json::{Value, json};

use crate::flow_tests::{BROKER_DIR, BROKER_NAME, Broker, FixtureMachine, broker_id, prepared};
use crate::force_tests::{
    PORTABLE, ask_counting, assert_nothing_ticked, assert_preselected_plan_is_empty, force_fixture,
    force_settings, targets,
};
use crate::testkit::{ME, SECS, kind};

/// The program removed outside Purge: no Uninstall key any more, but leftovers in its folder, the
/// user's AppData, and the `Software` keys of the user and of the machine.
const GONE_KEY: &str = "Gone Tool_is1";
const GONE_NAME: &str = "Gone Tool";
const GONE_PUBLISHER: &str = "Gone Co";
const GONE_DIR: &str = r"C:\Program Files\Gone Tool";
const GONE_DATA: &str = r"C:\Users\tester\AppData\Roaming\Gone Tool";

fn gone_id() -> ProgramId {
    ProgramId::machine(View::K64, GONE_KEY).unwrap()
}

fn byname_fixture() -> Fixture {
    let mut fx = force_fixture();
    fx.add_file(&format!(r"{GONE_DIR}\left.dat"), 1024);
    fx.add_file(&format!(r"{GONE_DATA}\settings.ini"), 100);
    fx.set_value(
        &format!(r"HKU\{ME}\Software\{GONE_PUBLISHER}\{GONE_NAME}"),
        "LastDir",
        RegData::from_sz(GONE_DIR),
    );
    fx.set_value(
        &format!(r"HKLM\SOFTWARE\{GONE_PUBLISHER}\{GONE_NAME}"),
        "InstallPath",
        RegData::from_sz(GONE_DIR),
    );
    fx.add_file(r"C:\Users\tester\Documents\report.docx", 10);
    fx
}

fn start() -> Broker {
    Broker::start_with_settings(FixtureMachine::new(byname_fixture()), force_settings())
}

fn row(id: &ProgramId, name: &str, publisher: Option<&str>, folder: Option<&str>) -> Value {
    let mut removed = json!({ "program_id": id, "display_name": name });
    if let Some(publisher) = publisher {
        removed["publisher"] = json!(publisher);
    }
    if let Some(folder) = folder {
        removed["install_location"] = json!(folder);
    }
    json!({ "removed": removed })
}

fn scan_by_name(c: &crate::testkit::Client, id: u64, params: Value) -> (Value, usize) {
    ask_counting(c, id, "leftovers.scan", params)
}

/// I9/I10 over a whole scan: every root, and every piece of evidence of every candidate (top-level
/// or absorbed), is `UserWritable`; so Rule T keeps every machine-scope target from Tier A proof.
fn assert_all_user_writable(scan: &crate::scan::Scan) {
    for root in &scan.fingerprint.roots {
        assert_eq!(root.trust, SourceTrust::UserWritable, "{root:?}");
    }
    for candidate in scan.doc.items.iter().chain(&scan.doc.absorbed) {
        for evidence in &candidate.evidence {
            assert_eq!(
                evidence.trust,
                SourceTrust::UserWritable,
                "{:?}: {evidence:?}",
                candidate.target
            );
        }
    }
}

/// The synthetic id of a scan by name: in the served user's own hive, never an Uninstall key's.
fn assert_synthetic(scan: &crate::scan::Scan) {
    assert!(is_removed_id(&scan.program), "{}", scan.program);
    assert_eq!(scan.program.hive_sid(), Some(ME), "{}", scan.program);
    assert!(
        scan.session.is_none(),
        "a scan by name has no uninstall session"
    );
    assert!(
        scan.doc
            .items
            .iter()
            .chain(&scan.doc.absorbed)
            .all(|c| c.scanner != OWN_UNINSTALL_KEY),
        "a scan by name offers no Uninstall key"
    );
}

#[test]
fn a_scan_by_name_is_forced_user_writable_and_writes_nothing() {
    let mut b = start();
    let c = b.client();
    let stored_before = b.machine.stored_ids();
    let (reply, notes) = scan_by_name(
        &c,
        2,
        row(&gone_id(), GONE_NAME, Some(GONE_PUBLISHER), Some(GONE_DIR)),
    );
    let result = &reply["result"];
    assert_eq!(result["mode"], "forced", "{reply}");
    assert_eq!(result["counts"]["preselected"], 0, "{reply}");
    assert_eq!(result["counts"]["safe"], 0, "{reply}");
    assert_eq!(result["app_name"], GONE_NAME, "{reply}");
    assert!(notes > 0, "a scan sends its progress");

    let slot = b.scan();
    let scan = &slot.scan;
    assert_eq!(scan.mode, ScanMode::Forced);
    assert_nothing_ticked(scan);
    assert_synthetic(scan);
    assert_all_user_writable(scan);
    assert_eq!(scan.program_roots, [GONE_DIR]);
    assert_eq!(scan.fingerprint.app.display_name, GONE_NAME);
    // Leftovers were found (the folder, the user's data, the Software keys), all unticked.
    let folder = Target::Path {
        path: GONE_DIR.to_owned(),
    };
    assert_eq!(targets(scan, &folder).len(), 1, "{:#?}", scan.doc.items);
    assert!(
        scan.doc.items.len() >= 2,
        "the scan by name finds the leftovers: {:#?}",
        scan.doc.items
    );
    // A machine-scope target is there, and no Tier A proof of it counts: it is never Safe.
    let machine_key = scan
        .doc
        .items
        .iter()
        .chain(&scan.doc.absorbed)
        .find(|c| matches!(&c.target, Target::RegKey { path } | Target::RegValue { path, .. } if path.starts_with(r"HKLM\SOFTWARE\Gone Co")));
    let candidate = machine_key.unwrap_or_else(|| {
        panic!(
            "the machine's Software key of the program is found: {:#?}",
            scan.doc
                .items
                .iter()
                .map(|c| (
                    &c.target,
                    c.evidence
                        .iter()
                        .map(|e| (e.kind, e.tier, e.trust))
                        .collect::<Vec<_>>()
                ))
                .collect::<Vec<_>>()
        )
    });
    {
        let decision = candidate.decision.as_ref().unwrap();
        assert_ne!(decision.band, purge_model::Band::Safe, "{candidate:#?}");
        assert!(!decision.preselected, "{candidate:#?}");
    }
    // Nothing was written into the fingerprint store.
    assert_eq!(b.machine.stored_ids(), stored_before);
    let scan_id = result["scan_id"].as_str().unwrap().to_owned();
    drop(slot);
    assert_preselected_plan_is_empty(&c, 3, &scan_id);
    assert!(b.machine.runs().is_empty());
    c.close();
    b.exit(SECS);
}

/// The plan's hostile inputs that the broker scans: each is forced, with no Safe and no ticked row,
/// and every fact `UserWritable`.
#[test]
fn no_accepted_hostile_row_gets_a_tick() {
    let mut b = start();
    let c = b.client();
    let stored_before = b.machine.stored_ids();
    let rows = [
        // A publisher of Microsoft, and a name that is Windows' own.
        row(&gone_id(), GONE_NAME, Some("Microsoft Corporation"), None),
        row(&gone_id(), "Windows", Some("Microsoft"), None),
        row(
            &gone_id(),
            "Microsoft Windows",
            Some("Microsoft Corporation"),
            None,
        ),
        // A name of an installed program's publisher, and one word every program has.
        row(&gone_id(), "Purge Tests", None, None),
        row(&gone_id(), "Update", Some("Purge Tests"), None),
        // A one-letter name, and the longest name the DTO takes.
        row(&gone_id(), "a", None, None),
        row(&gone_id(), &"n".repeat(256), None, None),
        // A folder that is gone: left out, the scan still runs by name.
        row(&gone_id(), GONE_NAME, None, Some(r"C:\Tools\Missing")),
        row(
            &gone_id(),
            GONE_NAME,
            None,
            Some(r"C:\Program Files\Gone Tool Old\"),
        ),
        // A per-user id of the served account, and a 32-bit one.
        row(
            &ProgramId::user(ME, View::K64, "Gone Tool").unwrap(),
            GONE_NAME,
            Some(GONE_PUBLISHER),
            Some(GONE_DATA),
        ),
        row(
            &ProgramId::machine(View::K32, GONE_KEY).unwrap(),
            GONE_NAME,
            None,
            Some(GONE_DIR),
        ),
    ];
    for (n, params) in rows.into_iter().enumerate() {
        let (reply, _) = scan_by_name(&c, 2 + n as u64, params.clone());
        assert_eq!(reply["result"]["mode"], "forced", "{params}: {reply}");
        assert_eq!(reply["result"]["counts"]["preselected"], 0, "{params}");
        assert_eq!(reply["result"]["counts"]["safe"], 0, "{params}");
        let slot = b.scan();
        assert_nothing_ticked(&slot.scan);
        assert_synthetic(&slot.scan);
        assert_all_user_writable(&slot.scan);
        if params["removed"]["install_location"]
            .as_str()
            .is_some_and(|l| l.contains("Missing") || l.contains("Old"))
        {
            assert!(slot.scan.program_roots.is_empty(), "{params}");
            assert!(
                slot.scan
                    .warnings
                    .iter()
                    .any(|w| w.message.contains("is not there")),
                "{params}: {:?}",
                slot.scan.warnings
            );
        }
    }
    assert_eq!(b.machine.stored_ids(), stored_before);
    assert!(b.machine.runs().is_empty());
    c.close();
    b.exit(SECS);
}

/// The plan's hostile inputs that the broker refuses, each by the reason code of a folder scan
/// (package 4) or `other_app` for an installed program, before a single `scan.progress` line, and
/// with no scan kept.
#[test]
fn every_refused_row_is_refused_by_its_code_before_any_scan() {
    let gone = gone_id();
    let folder = |path: &str| row(&gone, GONE_NAME, Some(GONE_PUBLISHER), Some(path));
    let cases: Vec<(Value, &str)> = vec![
        // The program is installed: by its id (another name), or by its name (another id), in any
        // case.
        (row(&broker_id(), "Something Else", None, None), "other_app"),
        (row(&gone, BROKER_NAME, None, None), "other_app"),
        (row(&gone, "purge test app", None, None), "other_app"),
        (
            row(&gone, "PURGE TEST APP", Some("Purge Tests"), None),
            "other_app",
        ),
        // A system folder.
        (folder(r"C:\"), "deny_listed"),
        (folder(r"C:\Windows"), "deny_listed"),
        (folder(r"C:\Windows\System32"), "deny_listed"),
        (folder(r"C:\Program Files"), "deny_listed"),
        (folder(r"C:\Program Files\"), "deny_listed"),
        (folder(r"C:\Program Files (x86)"), "deny_listed"),
        (folder(r"C:\ProgramData"), "deny_listed"),
        (folder(r"C:\Users"), "deny_listed"),
        (folder(r"C:\Program Files\Windows Defender"), "deny_listed"),
        (folder(r"C:\Tools\Purge"), "deny_listed"),
        // Another program's folder: its own, inside it, holding it, an MSI product's components.
        (folder(BROKER_DIR), "other_app"),
        (folder(r"C:\Program Files\Purge Test App\sub"), "other_app"),
        (folder(r"C:\Tools\Suite"), "other_app"),
        (folder(r"C:\Apps\Loose"), "other_app"),
        (folder(r"C:\Program Files\VendorC\Four"), "other_app"),
        (folder(r"C:\Program Files\Purge Orphan App"), "other_app"),
        // A user's folders: the profile, Documents, inside Documents, Desktop, a sync root, another
        // user's profile.
        (folder(r"C:\Users\tester"), "known_folder"),
        (folder(r"C:\Users\tester\Documents"), "known_folder"),
        (
            folder(r"C:\Users\tester\Documents\Portable"),
            "known_folder",
        ),
        (folder(r"C:\Users\tester\Desktop"), "known_folder"),
        (folder(r"C:\Users\tester\AppData\Roaming"), "known_folder"),
        (folder(r"C:\Users\tester\OneDrive\Tool"), "known_folder"),
        (folder(r"C:\Users\other\Stuff"), "known_folder"),
        // A junction, a symbolic link, a folder reached through a junction, a file.
        (folder(r"C:\Tools\SysLink"), "not_a_folder"),
        (folder(r"C:\Tools\DirLink"), "not_a_folder"),
        (folder(r"C:\Tools\SysLink\System32"), "not_a_folder"),
        (folder(r"C:\Tools\Portable Tool\tool.ini"), "not_a_folder"),
        // An 8.3 name (of a folder, and one leading into another program's), `..`, a trailing dot.
        (folder(r"C:\Tools\PORTAB~1"), "not_canonical"),
        (folder(r"C:\PROGRA~1\Purge Test App"), "not_canonical"),
        (
            folder(r"C:\Tools\Portable Tool\..\Portable Tool"),
            "not_canonical",
        ),
        (folder(r"C:\Tools\Portable Tool."), "not_canonical"),
    ];
    let mut b = start();
    let c = b.client();
    for (n, (params, code)) in cases.iter().enumerate() {
        let (reply, notes) = scan_by_name(&c, 2 + n as u64, params.clone());
        assert_eq!(kind(&reply), "runtime", "{params}: {reply}");
        let refused = &reply["error"]["data"]["refused"];
        assert_eq!(refused["code"], *code, "{params}: {reply}");
        assert_eq!(
            notes, 0,
            "{params}: a refusal comes before any scan.progress"
        );
        let message = reply["error"]["data"]["message"].as_str().unwrap_or("");
        assert!(
            message.starts_with("Nothing was scanned") || *code == "other_app",
            "{reply}"
        );
        if *code == "other_app" {
            assert!(refused["name"].is_string(), "{params}: {reply}");
        }
    }
    assert!(
        b.scans.lock().unwrap().is_empty(),
        "no refused row was scanned"
    );
    // The user's words for an installed program.
    let (reply, _) = scan_by_name(&c, 900, row(&gone, BROKER_NAME, None, None));
    assert_eq!(
        reply["error"]["data"]["message"],
        "A program named Purge Test App is installed, so Purge cannot tell its files from the \
         removed one's. Nothing was scanned.",
        "{reply}"
    );
    // The portable folder of the fixture is nobody's: as an install folder it is accepted.
    let (ok, _) = scan_by_name(&c, 1000, folder(PORTABLE));
    assert_eq!(ok["result"]["mode"], "forced", "{ok}");
    assert!(b.machine.runs().is_empty());
    c.close();
    b.exit(SECS);
}

/// Overlong, empty and odd strings never reach the broker's code: the request is `-32602` and no
/// scan is kept. A UNC path or a device path is no folder of the wire.
#[test]
fn the_dto_refuses_overlong_and_odd_rows() {
    let gone = gone_id();
    let long = "n".repeat(257);
    let cases = [
        row(&gone, "", None, None),
        row(&gone, " ", None, None),
        row(&gone, &long, None, None),
        row(&gone, GONE_NAME, Some(""), None),
        row(&gone, GONE_NAME, Some(&long), None),
        row(&gone, "Gone\u{202e}Tool", None, None),
        row(&gone, "Gone\u{200b}Tool", None, None),
        row(&gone, "Gone\nTool", None, None),
        row(&gone, " Gone Tool", None, None),
        row(&gone, r"C:\Windows", None, None),
        row(&gone, "%WINDIR%", None, None),
        row(&gone, "Gone*", None, None),
        row(&gone, GONE_NAME, None, Some(r"\\server\share\Gone Tool")),
        row(&gone, GONE_NAME, None, Some(r"\\?\C:\Windows")),
        row(&gone, GONE_NAME, None, Some(r"C:/Windows")),
        row(&gone, GONE_NAME, None, Some("")),
        row(&gone, GONE_NAME, None, Some(r"C:\Gone:stream")),
        row(
            &ProgramId::machine(View::K64, "purge-path:Portable Tool").unwrap(),
            GONE_NAME,
            None,
            None,
        ),
        row(
            &ProgramId::user(ME, View::K64, "purge-name:Gone Tool_is1").unwrap(),
            GONE_NAME,
            None,
            None,
        ),
        row(
            &ProgramId::machine(View::K64, "k".repeat(256)).unwrap(),
            GONE_NAME,
            None,
            None,
        ),
        json!({ "removed": { "program_id": gone, "display_name": GONE_NAME, "version": "1" } }),
        json!({ "removed": { "program_id": gone, "display_name": GONE_NAME }, "path": PORTABLE }),
    ];
    let mut b = start();
    let c = b.client();
    for (n, params) in cases.iter().enumerate() {
        let (reply, notes) = scan_by_name(&c, 2 + n as u64, params.clone());
        assert_eq!(reply["error"]["code"], -32602, "{params}: {reply}");
        assert_eq!(notes, 0, "{params}");
    }
    assert!(b.scans.lock().unwrap().is_empty(), "nothing was scanned");
    c.close();
    b.exit(SECS);
}

/// A program the broker holds a record of is scanned from that record, never from the row's texts:
/// the row's made-up name and folder are not used, and the scan stays `forced` (a by-name request is
/// never raised to the record's `external` mode).
#[test]
fn a_program_with_a_record_is_scanned_from_its_record() {
    let mut b = start();
    let c = b.client();
    prepared(&c, 2, &[broker_id()]);
    assert!(b.machine.stored(&broker_id()).is_some(), "a record");
    let (reply, _) = scan_by_name(
        &c,
        3,
        row(
            &broker_id(),
            "Made Up",
            Some("Microsoft"),
            Some(r"C:\Windows"),
        ),
    );
    assert_eq!(reply["result"]["mode"], "forced", "{reply}");
    assert_eq!(reply["result"]["app_name"], BROKER_NAME, "{reply}");
    let slot = b.scan();
    assert_eq!(slot.scan.program, broker_id());
    assert_eq!(slot.scan.fingerprint.app.display_name, BROKER_NAME);
    assert_nothing_ticked(&slot.scan);
    c.close();
    b.exit(SECS);
}

#[test]
fn a_by_name_id_never_has_a_stored_fingerprint() {
    let mut b = start();
    let c = b.client();
    scan_by_name(&c, 2, row(&gone_id(), GONE_NAME, None, None));
    let id = b.scan().scan.program.clone();
    assert!(is_removed_id(&id), "{id}");
    let (reply, _) = ask_counting(&c, 3, "leftovers.scan", json!({ "program_id": id }));
    assert_eq!(kind(&reply), "gone", "{reply}");
    c.close();
    b.exit(SECS);
}

/// Another account's program is `gone` before anything is read, as for every request that names a
/// program.
#[test]
fn another_accounts_program_is_gone() {
    let mut b = start();
    let c = b.client();
    let other = ProgramId::user("S-1-5-21-9-9-9-1002", View::K64, "Gone Tool").unwrap();
    let (reply, notes) = scan_by_name(&c, 2, row(&other, GONE_NAME, None, None));
    assert_eq!(kind(&reply), "gone", "{reply}");
    assert_eq!(notes, 0);
    assert!(b.scans.lock().unwrap().is_empty());
    c.close();
    b.exit(SECS);
}
