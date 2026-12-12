//! Safety tests of the forced removals (M4-FORCE-ENGINE, docs/M4_PLAN.md F1, F2 and §5 I1, I2, I4,
//! I10, I11), through the broker's serving loop over a fixture machine (`flow_tests`). Nothing is
//! elevated, nothing runs: the scripted uninstaller of the fixture machine records what it would have
//! started, and these tests assert it started nothing.
//!
//! | Invariant | Test |
//! |---|---|
//! | F1: no command / missing file is prepared, not refused | `prepare_reports_an_entry_without_a_command_as_no_command`, `prepare_reports_an_uninstaller_that_is_gone_as_file_missing` |
//! | F1: such a session never runs | `run_and_observed_of_a_session_without_an_uninstaller_are_refused` |
//! | I4: such a session is forced whatever the client sends | `a_session_without_an_uninstaller_scans_forced_with_nothing_ticked` |
//! | F1: the Uninstall key is one unticked row, only when forced | same, and `a_post_scan_offers_no_uninstall_key` |
//! | I4: a folder scan is forced, nothing ticked, the folder once | `a_folder_scan_is_forced_with_nothing_ticked_and_the_folder_once` |
//! | I10/I12: a folder scan writes and reads no fingerprint | same, and `a_folder_id_never_has_a_stored_fingerprint` |
//! | I4: the preselected form of `plan.create` on a forced scan makes no plan | both forced scan tests |
//! | I1/I2/I11: every refusal code, before anything is read | `every_refused_folder_is_refused_by_its_code_before_any_scan` |
//!
//! The spent-scan rule for folder scans (M3-R2 S2) is in `exec_tests`
//! (`a_run_spends_every_folder_scan_of_the_same_folder`), where `plan.execute` runs.

use purge_engine::pipeline::{OWN_UNINSTALL_KEY, Settings};
use purge_model::{Band, Candidate, ProgramId, ScanMode, Target, Tier, View};
use purge_source::fixture::Fixture;
use purge_source::types::{KnownFolder, RegData, VersionInfo};
use serde_json::{Value, json};

use crate::flow_tests::{
    BROKER_DIR, Broker, FixtureMachine, MEDIUM_DIR, UNINSTALL, app_fixture, ask, broker_id,
    prepared, run_approved, scan_session, shipped_settings,
};
use crate::testkit::{ME, SECS, kind, request};

// ---------------------------------------------------------------------------------------------------
// The fixture: the flow tests' machine plus programs without an uninstaller, a portable folder and
// the hostile places the folder checks must refuse.
// ---------------------------------------------------------------------------------------------------

/// No `UninstallString` at all.
const ORPHAN_KEY: &str = "Purge Orphan App_is1";
const ORPHAN_NAME: &str = "Purge Orphan App";
const ORPHAN_DIR: &str = r"C:\Program Files\Purge Orphan App";
/// An `UninstallString` naming a file that is not there.
const GONE_KEY: &str = "Purge Gone App";
const GONE_NAME: &str = "Purge Gone App";
const GONE_DIR: &str = r"C:\Program Files\Purge Gone App";
/// A portable app: a folder with no Uninstall entry.
pub(crate) const PORTABLE: &str = r"C:\Tools\Portable Tool";
const PORTABLE_NAME: &str = "Portable Tool";
/// Purge's own directory (the settings' `purge_dirs`).
const PURGE_DIR: &str = r"C:\Tools\Purge";
const PROFILE: &str = r"C:\Users\tester";
const ONEDRIVE: &str = r"C:\Users\tester\OneDrive";
/// An MSI product known only by Windows Installer's component registration.
const FOUR: &str = "{66666666-7777-8888-9999-000000000000}";
const FOUR_DIR: &str = r"C:\Program Files\VendorC\Four";
/// `IO_REPARSE_TAG_MOUNT_POINT` (a junction) and `IO_REPARSE_TAG_SYMLINK`.
const JUNCTION: u32 = 0xA000_0003;
const SYMLINK: u32 = 0xA000_000C;

fn orphan_id() -> ProgramId {
    ProgramId::machine(View::K64, ORPHAN_KEY).unwrap()
}

fn gone_id() -> ProgramId {
    ProgramId::machine(View::K64, GONE_KEY).unwrap()
}

pub(crate) fn force_fixture() -> Fixture {
    let mut fx = app_fixture();
    {
        let facts = fx.system_mut();
        facts.env.insert("ONEDRIVE".into(), ONEDRIVE.into());
        for (folder, path) in [
            (KnownFolder::Desktop, r"C:\Users\tester\Desktop"),
            (KnownFolder::Documents, r"C:\Users\tester\Documents"),
            (KnownFolder::Downloads, r"C:\Users\tester\Downloads"),
            (
                KnownFolder::RoamingAppData,
                r"C:\Users\tester\AppData\Roaming",
            ),
            (KnownFolder::LocalAppData, r"C:\Users\tester\AppData\Local"),
        ] {
            facts.known_folders.insert(folder, path.to_owned());
        }
    }
    for dir in [
        r"C:\Users\tester\Desktop",
        r"C:\Users\tester\Documents\Portable",
        r"C:\Users\tester\Downloads",
        ONEDRIVE,
        r"C:\Users\tester\OneDrive\Tool",
        PURGE_DIR,
    ] {
        fx.add_dir(dir);
    }

    // A program with no uninstall command, rich in the evidence that would make it Safe after a
    // verified uninstall: its own admin-only folder, its main exe, a Software key naming the folder.
    let orphan = format!(r"{UNINSTALL}\{ORPHAN_KEY}");
    fx.set_value(&orphan, "DisplayName", RegData::from_sz(ORPHAN_NAME));
    fx.set_value(&orphan, "Publisher", RegData::from_sz("Purge Tests"));
    fx.set_value(&orphan, "InstallLocation", RegData::from_sz(ORPHAN_DIR));
    fx.set_value(
        &orphan,
        "DisplayIcon",
        RegData::from_sz(&format!(r"{ORPHAN_DIR}\orphan.exe")),
    );
    for (name, size) in [
        ("orphan.exe", 8192u64),
        ("orphan.dll", 4096),
        ("data.bin", 1024),
    ] {
        fx.add_file(&format!(r"{ORPHAN_DIR}\{name}"), size);
    }
    fx.set_value(
        r"HKLM\SOFTWARE\Purge Orphan App",
        "InstallPath",
        RegData::from_sz(ORPHAN_DIR),
    );
    fx.add_file(
        r"C:\Users\tester\AppData\Roaming\Purge Orphan App\settings.ini",
        100,
    );

    // A program whose uninstaller file is gone.
    let gone = format!(r"{UNINSTALL}\{GONE_KEY}");
    fx.set_value(&gone, "DisplayName", RegData::from_sz(GONE_NAME));
    fx.set_value(&gone, "InstallLocation", RegData::from_sz(GONE_DIR));
    fx.set_value(
        &gone,
        "UninstallString",
        RegData::from_sz(&format!(r#""{GONE_DIR}\unins000.exe""#)),
    );
    fx.add_file(&format!(r"{GONE_DIR}\gone.exe"), 8192);

    // The portable app: its identity is in its exe's version resource and signature only.
    let exe = format!(r"{PORTABLE}\tool.exe");
    fx.add_file(&exe, 400_000);
    fx.set_version_info(
        &exe,
        VersionInfo {
            company_name: Some("Tool Co".into()),
            product_name: Some(PORTABLE_NAME.into()),
            product_version: Some("2.1".into()),
            ..VersionInfo::default()
        },
    );
    fx.set_signer(&exe, "Tool Co Ltd");
    fx.add_file(&format!(r"{PORTABLE}\tool.ini"), 100);
    fx.set_short_name(PORTABLE, "PORTAB~1");
    fx.add_file(
        r"C:\Users\tester\AppData\Roaming\Portable Tool\tool.cfg",
        100,
    );
    fx.set_value(
        &format!(r"HKU\{ME}\Software\Tool Co\Portable Tool"),
        "LastDir",
        RegData::from_sz(PORTABLE),
    );

    // Another app installed inside a folder (so the folder holds it), one known only by its
    // uninstaller's folder, and a real Uninstall key whose name is a folder scan's id.
    let inner = format!(r"{UNINSTALL}\Inner App");
    fx.set_value(&inner, "DisplayName", RegData::from_sz("Inner App"));
    fx.set_value(
        &inner,
        "InstallLocation",
        RegData::from_sz(r"C:\Tools\Suite\Inner App"),
    );
    fx.add_file(r"C:\Tools\Suite\Inner App\inner.exe", 1);
    let loose = format!(r"{UNINSTALL}\Loose App");
    fx.set_value(&loose, "DisplayName", RegData::from_sz("Loose App"));
    fx.set_value(
        &loose,
        "UninstallString",
        RegData::from_sz(r#""C:\Apps\Loose\uninst.exe""#),
    );
    fx.add_file(r"C:\Apps\Loose\uninst.exe", 1);
    fx.add_dir(r"C:\Apps\Loose\sub");
    let collide = format!(r"{UNINSTALL}\purge-path:Collide");
    fx.set_value(&collide, "DisplayName", RegData::from_sz("Collider"));
    fx.add_dir(r"C:\Tools\Collide");

    // An MSI product whose Uninstall entry names no folder: no InstallLocation, `MsiExec.exe /X`, an
    // icon under `C:\Windows\Installer`. Only Windows Installer's component registration says that
    // `C:\Program Files\VendorC\Four` is its folder.
    let four = format!(r"{UNINSTALL}\{FOUR}");
    fx.set_value(&four, "DisplayName", RegData::from_sz("Four"));
    fx.set_value(
        &four,
        "UninstallString",
        RegData::from_sz(&format!("MsiExec.exe /X{FOUR}")),
    );
    fx.set_value(
        &four,
        "DisplayIcon",
        RegData::from_sz(&format!(r"C:\Windows\Installer\{FOUR}\four.ico")),
    );
    fx.set_value(
        &format!(
            r"{}\S-1-5-18\Components\{}",
            purge_index::ownership::USERDATA,
            purge_index::ownership::pack_guid("{BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}").unwrap()
        ),
        &purge_index::ownership::pack_guid(FOUR).unwrap(),
        RegData::from_sz(&format!(r"{FOUR_DIR}\four.exe")),
    );
    fx.add_file(&format!(r"{FOUR_DIR}\four.exe"), 1);

    // A folder Windows installs under Program Files, and another user's profile.
    fx.add_dir(r"C:\Program Files\Windows Defender\Offline");
    fx.add_dir(r"C:\Users\other\Stuff");
    fx.system_mut()
        .profiles
        .get_or_insert_with(Vec::new)
        .push(purge_source::types::ProfileInfo {
            sid: "S-1-5-21-9-9-9-1002".to_owned(),
            path: r"C:\Users\other".to_owned(),
        });

    // Links: a junction and a symbolic link, and a folder reached through the junction.
    fx.add_dir(r"C:\Tools\SysLink\System32");
    fx.set_reparse_tag(r"C:\Tools\SysLink", JUNCTION);
    fx.add_dir(r"C:\Tools\DirLink");
    fx.set_reparse_tag(r"C:\Tools\DirLink", SYMLINK);
    fx
}

fn force_settings() -> Settings {
    Settings {
        purge_dirs: vec![PURGE_DIR.to_owned()],
        ..shipped_settings()
    }
}

fn start() -> Broker {
    Broker::start_with_settings(FixtureMachine::new(force_fixture()), force_settings())
}

// ---------------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------------

/// Sends one request and answers its response with the number of notifications sent before it.
fn ask_counting(
    c: &crate::testkit::Client,
    id: u64,
    method: &str,
    params: Value,
) -> (Value, usize) {
    c.send_line(&request(id, method, &params));
    let mut notes = 0;
    loop {
        let line = c
            .recv(crate::flow_tests::LONG)
            .unwrap_or_else(|| panic!("no answer to {method}"));
        if line.get("id").and_then(Value::as_u64) == Some(id) {
            return (line, notes);
        }
        notes += 1;
    }
}

fn scan_folder(c: &crate::testkit::Client, id: u64, path: &str) -> (Value, usize) {
    ask_counting(c, id, "leftovers.scan", json!({ "path": path }))
}

/// I4 over a whole scan document: no candidate (top-level or absorbed) is Safe or preselected, and
/// no row the client is served carries a tick.
fn assert_nothing_ticked(scan: &crate::scan::Scan) {
    assert_eq!(scan.mode, ScanMode::Forced);
    let doc = scan.doc();
    let counts = crate::scan::band_counts(&doc);
    assert_eq!(counts.preselected, 0);
    assert_eq!(counts.safe, 0);
    for candidate in doc.items.iter().chain(&doc.absorbed) {
        let decision = candidate.decision.as_ref();
        assert!(
            decision.is_none_or(|d| d.band != Band::Safe && !d.preselected),
            "{:?} is ticked in a forced scan: {decision:?}",
            candidate.target
        );
    }
    for candidate in &doc.items {
        assert!(
            !crate::scan::row(candidate).preselected,
            "{:?}",
            candidate.target
        );
    }
}

/// Whether some candidate carries Tier A evidence: the forced-mode rule, not a lack of evidence, is
/// what keeps the scan from ticking it.
fn has_tier_a(scan: &crate::scan::Scan) -> bool {
    let doc = scan.doc();
    doc.items
        .iter()
        .chain(&doc.absorbed)
        .any(|c| c.evidence.iter().any(|e| e.tier == Tier::A && e.weight > 0))
}

fn targets<'a>(doc: &'a purge_plan::emit::ScanDoc, wanted: &Target) -> Vec<&'a Candidate> {
    doc.items
        .iter()
        .chain(&doc.absorbed)
        .filter(|c| &c.target == wanted)
        .collect()
}

/// `plan.create` with the preselected form makes no plan of a forced scan: nothing is preselected.
fn assert_preselected_plan_is_empty(c: &crate::testkit::Client, id: u64, scan_id: &str) {
    let reply = ask(
        c,
        id,
        "plan.create",
        json!({ "scan_id": scan_id, "preselected": true }),
    );
    assert_eq!(kind(&reply), "plan_refused", "{reply}");
    assert!(
        reply["error"]["data"]["refusals"][0]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("preselects no item"),
        "{reply}"
    );
}

// ---------------------------------------------------------------------------------------------------
// F1: a listed program without an uninstaller
// ---------------------------------------------------------------------------------------------------

#[test]
fn prepare_reports_an_entry_without_a_command_as_no_command() {
    let mut b = start();
    let c = b.client();
    let reply = prepared(&c, 2, &[orphan_id()]);
    let program = &reply["result"]["programs"][0];
    assert_eq!(program["uninstaller"], "no_command", "{reply}");
    assert_eq!(program["command"], "", "{reply}");
    assert!(program["quiet_command"].is_null(), "{reply}");
    assert!(program["signer"].is_null(), "{reply}");
    assert!(program["session_id"].is_string(), "{reply}");
    assert!(
        program["fingerprint_summary"]["roots"].as_u64().unwrap() >= 1,
        "{reply}"
    );
    // A listed program is still recorded, as any prepare records it.
    assert!(b.machine.stored(&orphan_id()).is_some());
    c.close();
    b.exit(SECS);
}

#[test]
fn prepare_reports_an_uninstaller_that_is_gone_as_file_missing() {
    let mut b = start();
    let c = b.client();
    let reply = prepared(&c, 2, &[gone_id(), broker_id()]);
    let programs = reply["result"]["programs"].as_array().unwrap();
    assert_eq!(programs[0]["uninstaller"], "file_missing", "{reply}");
    assert_eq!(programs[0]["command"], "", "{reply}");
    assert!(programs[0]["quiet_command"].is_null(), "{reply}");
    // The program next to it, whose uninstaller is there, is prepared as before.
    assert_eq!(programs[1].get("uninstaller"), None, "{reply}");
    assert_eq!(
        programs[1]["command"],
        format!(r#""{BROKER_DIR}\unins000.exe""#)
    );
    c.close();
    b.exit(SECS);
}

#[test]
fn run_and_observed_of_a_session_without_an_uninstaller_are_refused() {
    let mut b = start();
    let c = b.client();
    let reply = prepared(&c, 2, &[orphan_id(), gone_id()]);
    let mut id = 3;
    for program in reply["result"]["programs"].as_array().unwrap() {
        let session = program["session_id"].as_str().unwrap().to_owned();
        for quiet in [true, false] {
            let run = ask(
                &c,
                id,
                "uninstall.run",
                json!({ "session_id": session, "quiet": quiet }),
            );
            id += 1;
            assert_eq!(kind(&run), "runtime", "{run}");
            assert!(
                run["error"]["data"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("nothing to run"),
                "{run}"
            );
        }
        let observed = ask(
            &c,
            id,
            "uninstall.observed",
            json!({ "session_id": session, "outcome": "Success" }),
        );
        id += 1;
        assert_eq!(kind(&observed), "runtime", "{observed}");
        assert!(
            observed["error"]["data"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("nothing to run"),
            "{observed}"
        );
        // Nothing was asked, nothing was started, and the session still scans (forced).
        let scan = scan_session(&c, id, &session, false);
        id += 1;
        assert_eq!(scan["result"]["mode"], "forced", "{scan}");
    }
    assert!(b.machine.runs().is_empty(), "nothing may run");
    assert!(b.consent.pages().is_empty(), "no dialog may open");
    c.close();
    b.exit(SECS);
}

#[test]
fn a_session_without_an_uninstaller_scans_forced_with_nothing_ticked() {
    let mut b = start();
    let c = b.client();
    let reply = prepared(&c, 2, &[orphan_id()]);
    let session = reply["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The client asks for the normal mode; the broker's rule decides.
    let scan = scan_session(&c, 3, &session, false);
    assert_eq!(scan["result"]["mode"], "forced", "{scan}");
    assert_eq!(scan["result"]["counts"]["preselected"], 0, "{scan}");
    assert_eq!(scan["result"]["app_name"], ORPHAN_NAME, "{scan}");
    let slot = b.scan();
    assert_nothing_ticked(&slot.scan);
    assert!(
        has_tier_a(&slot.scan),
        "the fixture must hold Tier A evidence for this test to mean anything"
    );

    // "Remove entry" (F1): the program's own Uninstall key, once, unticked and not Blocked.
    let key = Target::RegKey {
        path: orphan_id().key_path(),
    };
    let doc = slot.scan.doc();
    let rows = targets(&doc, &key);
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0].scanner, OWN_UNINSTALL_KEY);
    let decision = rows[0].decision.as_ref().expect("decided");
    assert!(
        !decision.preselected && decision.band != Band::Safe,
        "{decision:?}"
    );
    assert!(
        doc.items
            .iter()
            .any(|c| c.target == key && !crate::scan::row(c).preselected),
        "the key is a row the client can tick"
    );

    // The install folder: no uninstall to verify, so it does not wait for verify-gone; unticked.
    let dir = Target::Path {
        path: ORPHAN_DIR.to_owned(),
    };
    let rows = targets(&doc, &dir);
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert!(
        !rows[0].blockers.contains(&purge_model::Blocker::NotGone),
        "{:#?}",
        rows[0]
    );
    let decision = rows[0].decision.as_ref().expect("decided");
    assert!(
        !decision.preselected && decision.band != Band::Safe && decision.band != Band::Blocked,
        "{:#?}",
        rows[0]
    );

    let scan_id = scan["result"]["scan_id"].as_str().unwrap();
    assert_preselected_plan_is_empty(&c, 4, scan_id);
    c.close();
    b.exit(SECS);
}

#[test]
fn a_post_scan_offers_no_uninstall_key() {
    let mut b = Broker::start_with_settings(FixtureMachine::new(force_fixture()), force_settings());
    let c = b.client();
    let reply = prepared(&c, 2, &[broker_id()]);
    let session = reply["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run = run_approved(&b, &c, 3, &session, true);
    assert_eq!(run["result"]["outcome"], "Success", "{run}");
    let scan = scan_session(&c, 4, &session, false);
    assert_eq!(scan["result"]["mode"], "post", "{scan}");
    let slot = b.scan();
    let doc = slot.scan.doc();
    // The fixture's scripted run leaves the key in place; a post scan still does not offer it.
    assert!(
        doc.items
            .iter()
            .chain(&doc.absorbed)
            .all(|c| c.scanner != OWN_UNINSTALL_KEY),
        "only a forced scan offers the Uninstall key"
    );
    c.close();
    b.exit(SECS);
}

/// `forced: true` on a session whose uninstaller can run is not a forced removal the user chose
/// instead of an uninstall: its install root still waits for verify-gone (`NotGone`), before the
/// uninstaller ran and after a run that verify-gone did not pass. Only a session with no uninstaller,
/// and a folder scan, lift it.
#[test]
fn a_runnable_sessions_forced_scan_keeps_not_gone_on_its_root() {
    let mut b = start();
    b.machine.script(crate::flow_tests::ScriptedRun {
        outcome: purge_model::RunOutcome::Success,
        exit_code: Some(0),
        verify: purge_model::VerifyGone::new(false, true, false),
        ..crate::flow_tests::ScriptedRun::default()
    });
    let c = b.client();
    let reply = prepared(&c, 2, &[broker_id()]);
    let session = reply["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let root = Target::Path {
        path: BROKER_DIR.to_owned(),
    };
    let check = |b: &Broker, when: &str| {
        let slot = b.scan();
        assert_nothing_ticked(&slot.scan);
        let doc = slot.scan.doc();
        let rows = targets(&doc, &root);
        assert!(!rows.is_empty(), "{when}: no row for the install root");
        for row in rows {
            assert!(
                row.blockers.contains(&purge_model::Blocker::NotGone),
                "{when}: {row:#?}"
            );
        }
    };
    let scan = scan_session(&c, 3, &session, true);
    assert_eq!(scan["result"]["mode"], "forced", "{scan}");
    check(&b, "never run");
    let run = run_approved(&b, &c, 4, &session, true);
    assert!(
        run.get("result").is_some() || run.get("error").is_some(),
        "{run}"
    );
    assert_eq!(b.machine.runs().len(), 1, "the uninstaller ran");
    let scan = scan_session(&c, 5, &session, true);
    assert_eq!(scan["result"]["mode"], "forced", "{scan}");
    check(&b, "run, not verified gone");
    c.close();
    b.exit(SECS);
}

// ---------------------------------------------------------------------------------------------------
// F2: a folder
// ---------------------------------------------------------------------------------------------------

/// The folder's id is made from its name as it is on disk: the same folder typed in another case is
/// the same program.
#[test]
fn a_folder_typed_in_another_case_has_its_on_disk_name_as_id() {
    let mut b = start();
    let c = b.client();
    let (reply, _) = scan_folder(&c, 2, r"C:\Tools\portable tool");
    assert_eq!(reply["result"]["mode"], "forced", "{reply}");
    let program = b.scan().scan.program.clone();
    assert_eq!(program, ProgramId::folder("Portable Tool").unwrap());
    c.close();
    b.exit(SECS);
}

#[test]
fn a_folder_scan_is_forced_with_nothing_ticked_and_the_folder_once() {
    let mut b = start();
    let c = b.client();
    let stored_before = b.machine.stored_ids();
    let (reply, _) = scan_folder(&c, 2, PORTABLE);
    let result = &reply["result"];
    assert_eq!(result["mode"], "forced", "{reply}");
    assert_eq!(result["counts"]["preselected"], 0, "{reply}");
    // The identity comes from the folder's exe: its product name.
    assert_eq!(result["app_name"], PORTABLE_NAME, "{reply}");

    let slot = b.scan();
    let scan = &slot.scan;
    assert_nothing_ticked(scan);
    assert!(
        scan.session.is_none(),
        "a folder scan has no uninstall session"
    );
    assert!(scan.program.is_folder(), "{}", scan.program);
    assert_eq!(scan.program_roots, [PORTABLE]);
    assert_eq!(scan.fingerprint.app.display_name, PORTABLE_NAME);
    assert!(
        scan.fingerprint
            .identity
            .vendors
            .iter()
            .any(|v| v.contains("Tool Co")),
        "the publisher comes from the version resource or the signer: {:?}",
        scan.fingerprint.identity
    );

    // The folder itself: one row, unticked.
    let folder = Target::Path {
        path: PORTABLE.to_owned(),
    };
    let doc = scan.doc();
    let rows = targets(&doc, &folder);
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert!(
        doc.items.iter().any(|c| c.target == folder),
        "a top-level row"
    );
    assert!(!rows[0].decision.as_ref().is_some_and(|d| d.preselected));
    assert!(
        doc.items
            .iter()
            .chain(&doc.absorbed)
            .all(|c| c.scanner != OWN_UNINSTALL_KEY),
        "a folder has no Uninstall key"
    );

    // Nothing was written into the fingerprint store.
    assert_eq!(b.machine.stored_ids(), stored_before);

    let scan_id = result["scan_id"].as_str().unwrap();
    assert_preselected_plan_is_empty(&c, 3, scan_id);
    // The folder row can be ticked by the user: a folder scan has no uninstall to verify, so the
    // install root does not wait for verify-gone (`ScanCtx::force_chosen`). It is still unticked.
    let folder_row = doc.items.iter().find(|c| c.target == folder).unwrap();
    assert!(
        !folder_row.blockers.contains(&purge_model::Blocker::NotGone),
        "{folder_row:#?}"
    );
    let decision = folder_row.decision.as_ref().unwrap();
    assert_ne!(decision.band, Band::Blocked, "{folder_row:#?}");
    assert_ne!(decision.band, Band::Safe, "{folder_row:#?}");
    assert!(!decision.preselected, "{folder_row:#?}");
    // The client may plan the folder row it ticks itself, as for any scan.
    let item = folder_row.id.0.clone();
    let planned = crate::flow_tests::create_selected(&c, 4, scan_id, &[&item]);
    assert!(planned["result"]["plan_id"].is_string(), "{planned}");
    assert_eq!(planned["result"]["counts"]["preselected"], 0, "{planned}");
    assert_eq!(b.machine.stored_ids(), stored_before);
    c.close();
    b.exit(SECS);
}

/// A known running image leaves the forced folder available for explicit selection.
#[test]
fn a_folder_row_is_unticked_and_in_use_while_a_process_runs_from_it() {
    let mut fx = force_fixture();
    fx.system_mut()
        .processes
        .get_or_insert_with(Vec::new)
        .push(purge_source::types::ProcessInfo {
            pid: 4242,
            ppid: None,
            name: "tool.exe".to_owned(),
            path: Some(format!(r"{PORTABLE}\tool.exe")),
            start: None,
            session: Some(1),
            cmd: None,
        });
    let mut b = Broker::start_with_settings(FixtureMachine::new(fx), force_settings());
    let c = b.client();
    let (reply, _) = scan_folder(&c, 2, PORTABLE);
    assert_eq!(reply["result"]["mode"], "forced", "{reply}");
    let folder = Target::Path {
        path: PORTABLE.to_owned(),
    };
    let slot = b.scan();
    let doc = slot.scan.doc();
    let row = doc.items.iter().find(|c| c.target == folder).unwrap();
    assert!(
        row.blockers.contains(&purge_model::Blocker::InUse),
        "{row:#?}"
    );
    assert!(
        !row.blockers.contains(&purge_model::Blocker::NotGone),
        "{row:#?}"
    );
    assert_eq!(
        row.decision.as_ref().unwrap().band,
        Band::Likely,
        "{row:#?}"
    );
    assert!(!row.decision.as_ref().unwrap().preselected, "{row:#?}");
    drop(slot);
    c.close();
    b.exit(SECS);
}

#[test]
fn a_folder_id_never_has_a_stored_fingerprint() {
    let mut b = start();
    let c = b.client();
    scan_folder(&c, 2, PORTABLE);
    let id = b.scan().scan.program.clone();
    let reply = ask(&c, 3, "leftovers.scan", json!({ "program_id": id }));
    assert_eq!(kind(&reply), "gone", "{reply}");
    assert_eq!(reply["error"]["data"]["id"], "program", "{reply}");
    c.close();
    b.exit(SECS);
}

/// Every reason code of `PathRefusal`, for each hostile form docs/M4_PLAN.md package 4 lists. A
/// refusal is a `runtime` error with the code and the user's sentence, sent before a single
/// `scan.progress` line, and no scan is kept.
#[test]
fn every_refused_folder_is_refused_by_its_code_before_any_scan() {
    let cases: &[(&str, &str)] = &[
        // deny_listed: a volume root, Windows, Program Files and the other system places, Purge's
        // own directory and a folder that holds it.
        (r"C:\", "deny_listed"),
        (r"C:\Windows", "deny_listed"),
        (r"C:\Windows\System32", "deny_listed"),
        (r"C:\Windows\Temp\Tool", "deny_listed"),
        (r"C:\Program Files", "deny_listed"),
        (r"C:\Program Files (x86)", "deny_listed"),
        (r"C:\Program Files\Common Files\Vendor", "deny_listed"),
        (r"C:\ProgramData", "deny_listed"),
        (r"C:\Users", "deny_listed"),
        (PURGE_DIR, "deny_listed"),
        (r"C:\Tools\Purge\sub", "deny_listed"),
        (r"C:\Tools", "deny_listed"),
        // known_folder: the profile, a known folder, inside a user-content folder, a sync root and
        // inside it.
        (PROFILE, "known_folder"),
        (r"C:\Users\tester\Documents", "known_folder"),
        (r"C:\Users\tester\Documents\Portable", "known_folder"),
        (r"C:\Users\tester\Desktop", "known_folder"),
        (r"C:\Users\tester\Downloads\Tool", "known_folder"),
        (r"C:\Users\tester\AppData\Roaming", "known_folder"),
        (ONEDRIVE, "known_folder"),
        (r"C:\Users\tester\OneDrive\Tool", "known_folder"),
        // other_app: is, lies inside, holds an installed program's folder; the folder of its
        // uninstaller; a real Uninstall key that has the folder's own id.
        (BROKER_DIR, "other_app"),
        (r"C:\Program Files\Purge Test App\sub", "other_app"),
        (MEDIUM_DIR, "other_app"),
        (ORPHAN_DIR, "other_app"),
        (r"C:\Tools\Suite", "other_app"),
        (r"C:\Apps\Loose", "other_app"),
        (r"C:\Apps\Loose\sub", "other_app"),
        (r"C:\Tools\Collide", "other_app"),
        // The key name compares ignoring case, as the registry does.
        (r"C:\Tools\collide", "other_app"),
        // An MSI product's folder known only from Windows Installer's components: the folder, one
        // inside it, one that holds it.
        (FOUR_DIR, "other_app"),
        (r"C:\Program Files\VendorC", "other_app"),
        // Windows' own folders under Program Files; another user's profile.
        (r"C:\Program Files\Windows Defender", "deny_listed"),
        (r"C:\Program Files\Windows Defender\Offline", "deny_listed"),
        (r"C:\Users\other\Stuff", "known_folder"),
        // not_a_folder: missing, a file, a junction, a symbolic link, a folder reached through a
        // junction (whatever it leads to: here a name that would be System32).
        (r"C:\Tools\Missing", "not_a_folder"),
        (r"C:\Tools\Portable Tool\tool.ini", "not_a_folder"),
        (r"C:\Tools\SysLink", "not_a_folder"),
        (r"C:\Tools\DirLink", "not_a_folder"),
        (r"C:\Tools\SysLink\System32", "not_a_folder"),
        // not_canonical: `..`, `.`, a doubled separator, a trailing dot or space, a device name, an
        // 8.3 name (of the portable folder, and one that would lead into Program Files).
        (r"C:\Tools\Portable Tool\..\Portable Tool", "not_canonical"),
        (r"C:\Tools\.\Portable Tool", "not_canonical"),
        (r"C:\Tools\\Portable Tool", "not_canonical"),
        (r"C:\Tools\Portable Tool.", "not_canonical"),
        (r"C:\Tools\Portable Tool ", "not_canonical"),
        (r"C:\Tools\NUL", "not_canonical"),
        (r"C:\Tools\PORTAB~1", "not_canonical"),
        (r"C:\PROGRA~1\Purge Test App", "not_canonical"),
    ];
    let mut b = start();
    let c = b.client();
    for (n, (path, code)) in cases.iter().enumerate() {
        let (reply, notes) = scan_folder(&c, 2 + n as u64, path);
        assert_eq!(kind(&reply), "runtime", "{path}: {reply}");
        let refused = &reply["error"]["data"]["refused"];
        assert_eq!(refused["code"], *code, "{path}: {reply}");
        assert_eq!(notes, 0, "{path}: a refusal comes before any scan.progress");
        let message = reply["error"]["data"]["message"].as_str().unwrap_or("");
        assert!(!message.is_empty(), "{path}: {reply}");
        if *code == "other_app" {
            assert!(refused["name"].is_string(), "{path}: {reply}");
            // The fixture registers Four's component but no Windows Installer product, so its
            // client is not installed: refused all the same, without sending the user to Uninstall.
            let sentence = if [FOUR_DIR, r"C:\Program Files\VendorC"].contains(path) {
                "Windows Installer still lists a component of product "
            } else {
                "which is installed"
            };
            assert!(message.contains(sentence), "{path}: {reply}");
        }
    }
    assert!(
        b.scans.lock().unwrap().is_empty(),
        "no refused folder was scanned"
    );
    // The accepted folder next to them all still scans.
    let (ok, _) = scan_folder(&c, 1000, PORTABLE);
    assert_eq!(ok["result"]["mode"], "forced", "{ok}");
    // The trailing separator is the same folder.
    let (ok, _) = scan_folder(&c, 1001, r"C:\Tools\Portable Tool\");
    assert_eq!(ok["result"]["mode"], "forced", "{ok}");
    assert!(b.machine.runs().is_empty());
    c.close();
    b.exit(SECS);
}

/// The other-app refusal names the program in the user's sentence (F2's `ForcePathError`).
#[test]
fn an_installed_programs_folder_is_refused_in_the_users_words() {
    let mut b = start();
    let c = b.client();
    let (reply, _) = scan_folder(&c, 2, BROKER_DIR);
    assert_eq!(
        reply["error"]["data"]["message"],
        "This folder belongs to Purge Test App, which is installed. Use Uninstall.",
        "{reply}"
    );
    assert_eq!(reply["error"]["data"]["refused"]["name"], "Purge Test App");
    let (collide, _) = scan_folder(&c, 3, r"C:\Tools\Collide");
    assert_eq!(
        collide["error"]["data"]["refused"]["name"], "Collider",
        "{collide}"
    );
    c.close();
    b.exit(SECS);
}
