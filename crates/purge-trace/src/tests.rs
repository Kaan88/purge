//! Whole streams through the reducer: the made-up NSIS uninstall reduced to a golden document, and
//! the cases of T2 (foreign events), T3 (the tree) and T7 (hostile payloads, never a panic).

use std::cell::{Cell, RefCell};

use purge_model::{
    FileAttributionStop, FileTime, MAX_TRACE_BYTES, MAX_TRACE_ENTRIES, TraceDoc, TraceReason,
    TraceRoute, TraceState, TraceTarget,
};
use serde_json::json;

use crate::decode::has_unreadable_file_key;
use crate::fixture::{self, Ev, V};
use crate::layouts::{KERNEL_FILE, KERNEL_PROCESS, KERNEL_REGISTRY, LAYOUTS};
use crate::raw::{Guid, RawEvent};
use crate::record::Reader;
use crate::reduce::{Config, MAX_FILE_NAME_MEMORY, Reducer, reduce};
use crate::store::{MAX_MEMORY, Mem, eq_fold};
use crate::tree::{Root, Rules};

const VOL: &str = r"\Device\HarddiskVolume3";
const ROOT: u32 = 1000;
const AU: u32 = 1001;
const CMD: u32 = 1002;
const FOX: u32 = 1003;
const OTHER: u32 = 5000;
const FILE_OBJECT: u64 = 0xffff_b601_a420_0100;
const CMD_DELETED: &str = r"scratch\cmd-only.txt";
const NOT_FOUND: u32 = 0xC000_0034;

fn v(rest: &str) -> String {
    format!(r"{VOL}\{rest}")
}

fn config() -> Config {
    Config {
        route: TraceRoute::Broker,
        root: Root::Known {
            pid: ROOT,
            start: FileTime(50),
            image: r"C:\Program Files\Tool\uninst.exe".into(),
        },
        devices: vec![
            (VOL.into(), "C:".into()),
            (r"\Device\HarddiskVolume1".into(), "E:".into()),
        ],
        rules: Rules {
            roots: vec![r"C:\Program Files\Tool".into()],
            system_root: r"C:\Windows".into(),
        },
    }
}

/// What still exists when the watch ends: the install folder, which keeps the user's
/// `config.ini`. Everything else the streams remove is gone.
fn still_there(t: &TraceTarget) -> bool {
    eq_fold(t.path(), r"C:\Program Files\Tool")
}

/// Nothing exists any more.
fn all_gone(_: &TraceTarget) -> bool {
    false
}

fn run(events: &[Ev], lost: u64) -> TraceDoc {
    let doc = reduce(config(), events.iter().map(Ev::raw), lost, &still_there);
    assert_eq!(doc.validate(), Ok(()), "{doc:#?}");
    doc
}

/// A made-up NSIS uninstall: `uninst.exe` copies itself to `%TEMP%\~nsu.tmp\Au_.exe` and runs it;
/// `Au_.exe` removes the program's files and keys, leaves `config.ini` (so the folder stays),
/// empties a GUID-named folder and a codename key, makes one key, runs `cmd /c del` and opens the
/// vendor's survey page in a browser.
fn nsis() -> Vec<Ev> {
    let temp = r"Users\u\AppData\Local\Temp\~nsu.tmp";
    let mut e = vec![
        // The broker's runner started the root; its own start event changes nothing.
        fixture::start(4, ROOT, 50, 900, &v(r"Program Files\Tool\uninst.exe")),
        fixture::new_file(ROOT, &v(temp), true),
        fixture::new_file(ROOT, &v(&format!(r"{temp}\Au_.exe")), false),
        fixture::start(ROOT, AU, 60, ROOT, &v(&format!(r"{temp}\Au_.exe"))),
        fixture::stop(ROOT, 50),
    ];
    for (key, file) in [
        (1, r"Program Files\Tool\tool.exe"),
        (2, r"Program Files\Tool\readme.txt"),
        (3, r"Program Files\Tool\uninst.exe"),
        (4, r"Program Files\Tool\plugins\a.dll"),
        (5, r"Program Files\Tool\plugins"),
        // RMDir $INSTDIR: logged, though it fails (config.ini is left in it), so it counts toward
        // no `C:\Program Files` entry (review S3).
        (6, r"Program Files\Tool"),
        (7, r"Users\u\AppData\Local\{5E1A}\cache.db"),
        (8, r"Users\u\AppData\Local\{5E1A}\state.json"),
        (7, r"Users\u\AppData\Local\{5E1A}\cache.db"), // the disposition set twice
        (
            9,
            r"ProgramData\Microsoft\Windows\Start Menu\Programs\Tool.lnk",
        ),
    ] {
        e.push(fixture::delete(AU, key, &v(file)));
    }
    let uninstall = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Tool";
    e.extend([
        fixture::key_open(AU, false, 0, 0xA, 2, "", uninstall),
        fixture::key_delete(AU, 0xA, 0),
        fixture::key_close(AU, 0xA),
        fixture::key_open(
            AU,
            false,
            0,
            0xB,
            2,
            "",
            r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Software\Codename",
        ),
        fixture::value_delete(AU, 0xB, "InstallDir", 0),
        fixture::value_delete(AU, 0xB, "Version", 0),
        fixture::value_delete(AU, 0xB, "Missing", NOT_FOUND),
        fixture::key_close(AU, 0xB),
        // A key it makes, relative to an opened one.
        fixture::key_open(AU, false, 0, 0xC, 2, "", r"\REGISTRY\MACHINE\SOFTWARE"),
        fixture::key_open(AU, true, 0xC, 0xD, 1, "", r"Tool\Uninstall"),
        // Opening an existing key is not a creation.
        fixture::key_open(AU, true, 0xC, 0xE, 2, "", r"Microsoft"),
        // A key object never seen opened, and an application hive: unresolved, not guessed.
        fixture::key_delete(AU, 0xF, 0),
        fixture::key_open(AU, true, 0, 0x10, 1, "", r"\REGISTRY\A\{a}\Settings"),
        // cmd /c del, a helper. The VM saw no DeletePath for this route.
        fixture::start(AU, CMD, 70, AU, &v(r"Windows\System32\cmd.exe")),
        fixture::name(CMD, 77, &v(CMD_DELETED)),
        fixture::stop(CMD, 70),
        // The survey page: a foreign child, and nothing of it is recorded.
        fixture::start(
            AU,
            FOX,
            80,
            AU,
            &v(r"Program Files\Mozilla Firefox\firefox.exe"),
        ),
        fixture::new_file(
            FOX,
            &v(r"Users\u\AppData\Roaming\Mozilla\Firefox\p\x.sqlite"),
            false,
        ),
        fixture::delete(
            FOX,
            11,
            &v(r"Users\u\AppData\Roaming\Mozilla\Firefox\p\y.tmp"),
        ),
        fixture::stop(AU, 60),
    ]);
    e
}

#[test]
fn a_whole_nsis_uninstall_reduces_to_the_golden_trace() {
    let events = nsis();
    let doc = reduce(config(), events.iter().map(Ev::raw), 0, &|t| {
        assert!(
            !t.path().ends_with(CMD_DELETED),
            "cmd del left no removal request"
        );
        still_there(t)
    });
    assert_eq!(doc.validate(), Ok(()));
    let golden = json!({
        "schema": "purge.trace/1", "state": "watched", "reason": null, "route": "broker",
        "lost": 0, "processes": 3, "foreign_children": 1, "unparsed": 0, "unresolved": 2,
        "created": [
            {"target": {"type": "Path", "path": r"C:\Users\u\AppData\Local\Temp\~nsu.tmp"},
             "by": "uninst.exe"},
            {"target": {"type": "Path", "path": r"C:\Users\u\AppData\Local\Temp\~nsu.tmp\Au_.exe"},
             "by": "uninst.exe"},
            {"target": {"type": "RegKey", "path": r"HKLM\SOFTWARE\Tool\Uninstall"}, "by": "Au_.exe"}
        ],
        "cleared": [
            {"target": {"type": "Path", "path": r"C:\Program Files\Tool"}, "removed": 4,
             "by": "Au_.exe"},
            {"target": {"type": "Path", "path": r"C:\Program Files\Tool\plugins"}, "removed": 1,
             "by": "Au_.exe"},
            {"target": {"type": "Path", "path": r"C:\Users\u\AppData\Local\{5E1A}"}, "removed": 2,
             "by": "Au_.exe"},
            {"target": {"type": "Path",
                        "path": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"},
             "removed": 1, "by": "Au_.exe"},
            {"target": {"type": "RegKey",
                        "path": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"},
             "removed": 1, "by": "Au_.exe"},
            {"target": {"type": "RegKey", "path": r"HKU\S-1-5-21-1-2-3-1001\Software\Codename"},
             "removed": 2, "by": "Au_.exe"}
        ],
        "omitted": {"created": 0, "cleared": 0}
    });
    assert_eq!(serde_json::to_value(&doc).unwrap(), golden);
    let s = doc.summary();
    assert_eq!(
        (s.state, s.changes, s.processes),
        (TraceState::Watched, 3 + 11, 3)
    );
}

#[test]
fn losses_and_unparsed_events_are_gaps() {
    let doc = run(&nsis(), 37);
    assert_eq!((doc.state, doc.lost), (TraceState::WatchedWithGaps, 37));
    let mut events = nsis();
    let mut bad = fixture::delete(AU, 1, &v("x"));
    bad.payload.truncate(5);
    events.insert(6, bad);
    let doc = run(&events, 0);
    assert_eq!((doc.state, doc.unparsed), (TraceState::WatchedWithGaps, 1));
    assert!(doc.has_gaps());
}

/// T2: 10 000 foreign events, including truncated payloads with readable keys where required,
/// supply no evidence or counts.
#[test]
fn foreign_events_leave_no_trace() {
    let clean = run(&nsis(), 0);
    let mut events = nsis();
    let mut rng = Rng(7);
    for i in 0..10_000u32 {
        let path = v(&format!(r"Users\other\file{i}.txt"));
        let mut e = match i % 8 {
            0 => fixture::new_file(OTHER, &path, false),
            1 => fixture::delete(OTHER, u64::from(i), &path),
            2 => fixture::rename(OTHER, u64::from(i), &path),
            3 => fixture::key_open(OTHER, true, 0, 0x99, 1, "", r"\REGISTRY\MACHINE\SOFTWARE\X"),
            4 => fixture::key_delete(OTHER, 0xA, 0),
            5 => fixture::value_delete(OTHER, 0xB, "v", 0),
            6 => fixture::name(OTHER, u64::from(i), &path),
            _ => fixture::key_close(OTHER, 0xD),
        };
        if i % 3 == 0 {
            let cut = rng.below(e.payload.len() + 1);
            let truncated = RawEvent {
                payload: &e.payload[..cut],
                ..e.raw()
            };
            if !has_unreadable_file_key(&truncated) {
                e.payload.truncate(cut);
            }
        }
        let at = 1 + rng.below(events.len() - 1);
        events.insert(at, e);
    }
    // Their events with the ids of members' key objects did not close or delete anything either.
    assert_eq!(run(&events, 0), clean);
}

/// T2: events the reducer does not use are neither read nor counted, even from the tree.
#[test]
fn unused_events_are_not_counted() {
    let mut r = Reducer::new(config());
    for e in nsis() {
        r.push(&e.raw());
        if e.pid == AU {
            for (provider, id) in [
                (KERNEL_REGISTRY, 5u16),
                (KERNEL_REGISTRY, 4),
                (KERNEL_FILE, 12),
                (KERNEL_PROCESS, 5),
                (Guid::from_u128(1), 1),
            ] {
                r.push(&RawEvent {
                    provider,
                    id,
                    version: 0,
                    opcode: 0,
                    pid: AU,
                    tid: 1,
                    time: FileTime(0),
                    pointer_size: 8,
                    payload: &[0xAB; 3],
                });
            }
        }
    }
    let doc = r.finish(0, &still_there);
    assert_eq!(doc.unparsed, 0);
    assert_eq!(doc, run(&nsis(), 0));
    // Whereas an unknown version of a used event of the tree is counted.
    let mut r = Reducer::new(config());
    let e = fixture::delete(ROOT, 1, &v("x"));
    let mut raw = e.raw();
    raw.version = 9;
    r.push(&raw);
    assert_eq!(r.finish(0, &all_gone).unparsed, 1);
}

/// T3: a browser the uninstaller opens writes 500 files: none is recorded, it is one foreign child,
/// and what it starts is foreign too.
#[test]
fn a_foreign_child_and_its_children_are_never_in_the_tree() {
    let mut e = vec![fixture::start(
        ROOT,
        FOX,
        80,
        ROOT,
        &v(r"Program Files\Mozilla Firefox\firefox.exe"),
    )];
    for i in 0..500 {
        e.push(fixture::new_file(
            FOX,
            &v(&format!(r"Users\u\AppData\Roaming\Moz\f{i}")),
            false,
        ));
    }
    e.push(fixture::start(
        FOX,
        1100,
        81,
        FOX,
        &v(r"Windows\System32\cmd.exe"),
    ));
    e.push(fixture::delete(1100, 1, &v(r"Users\u\Desktop\a.txt")));
    let doc = run(&e, 0);
    assert!(doc.created.is_empty() && doc.cleared.is_empty());
    assert_eq!((doc.foreign_children, doc.processes), (1, 1));
}

/// T3: a Windows helper joins the tree and its observed removal is attributed to it.
#[test]
fn a_helper_child_is_in_the_tree() {
    let doc = run(
        &[
            fixture::start(ROOT, CMD, 70, ROOT, &v(r"Windows\SysWOW64\rundll32.exe")),
            fixture::delete(CMD, 1, &v(r"Program Files\Tool\a.dll")),
        ],
        0,
    );
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].by, "rundll32.exe");
    assert_eq!((doc.processes, doc.foreign_children), (2, 0));
}

/// T3: after the root stops, a new process with its id is not a member, nor is anything it does;
/// and a member whose stop was lost ends when another process takes its id.
#[test]
fn a_reused_process_id_is_not_a_member() {
    let doc = run(
        &[
            fixture::stop(ROOT, 50),
            fixture::start(OTHER, ROOT, 99, OTHER, &v(r"Program Files\Tool\uninst.exe")),
            fixture::new_file(ROOT, &v(r"Users\u\x.txt"), false),
            fixture::delete(ROOT, 1, &v(r"Users\u\y.txt")),
        ],
        0,
    );
    assert!(doc.created.is_empty() && doc.cleared.is_empty());
    assert_eq!(doc.processes, 1);
    let doc = run(
        &[
            fixture::start(ROOT, CMD, 70, ROOT, &v(r"Windows\System32\cmd.exe")),
            // CMD's stop is lost; its id goes to a process outside the tree.
            fixture::start(OTHER, CMD, 90, OTHER, &v(r"Windows\System32\cmd.exe")),
            fixture::delete(CMD, 1, &v(r"Users\u\y.txt")),
        ],
        0,
    );
    assert!(doc.cleared.is_empty());
}

#[test]
fn the_medium_route_without_its_root_is_not_watched() {
    let mut c = config();
    c.route = TraceRoute::Medium;
    c.root = Root::Find {
        image: r"C:\Program Files\Tool\uninst.exe".into(),
        client: 10,
        running: vec![(20, 10)],
    };
    // The same image, started by a process that is not below the client.
    let events = [
        fixture::start(OTHER, 30, 5, OTHER, &v(r"Program Files\Tool\uninst.exe")),
        fixture::new_file(30, &v(r"Users\u\x.txt"), false),
    ];
    let doc = reduce(c.clone(), events.iter().map(Ev::raw), 0, &all_gone);
    assert_eq!(
        doc,
        TraceDoc::not_watched(TraceRoute::Medium, TraceReason::RootNotFound)
    );
    assert_eq!(doc.validate(), Ok(()));
    // Started by the engine below the UI, it is the root.
    let events = [
        fixture::start(20, 31, 6, 20, &v(r"Program Files\Tool\uninst.exe")),
        fixture::new_file(31, &v(r"Users\u\x.txt"), false),
    ];
    let doc = reduce(c, events.iter().map(Ev::raw), 0, &all_gone);
    assert_eq!(
        (doc.route, doc.processes, doc.created.len()),
        (TraceRoute::Medium, 1, 1)
    );
    assert_eq!(doc.created[0].by, "uninst.exe");
}

#[test]
fn renames_probe_only_a_known_previous_name() {
    let events = [
        fixture::name(ROOT, 7, &v(r"staging\stale.dll")),
        fixture::name(ROOT, 7, &v(r"staging\a.dll")),
        fixture::rename(ROOT, 7, &v(r"Tool\a.dll")),
        fixture::name(ROOT, 7, &v(r"Tool\a.dll")),
        fixture::name(ROOT, 8, &v(r"Tool\b.dll")),
        fixture::rename(ROOT, 8, &v(r"Temp\b.dll")),
        fixture::name(ROOT, 8, &v(r"Temp\b.dll")),
        // A foreign name event does not supply the old path, and a name event after the
        // rename cannot retroactively supply it either.
        fixture::name(OTHER, 9, &v(r"Tool\foreign.dll")),
        fixture::rename(ROOT, 9, &v(r"Tool\c.dll")),
        fixture::name(ROOT, 9, &v(r"Tool\c.dll")),
    ];
    let probes = RefCell::new(Vec::new());
    let doc = reduce(config(), events.iter().map(Ev::raw), 0, &|t| {
        probes.borrow_mut().push(t.path().to_owned());
        // The source of the move into Tool could have been recreated after the rename.
        t.path() == r"C:\staging\a.dll"
    });
    assert!(doc.created.is_empty());
    assert_eq!(probes.into_inner(), [r"C:\staging\a.dll", r"C:\Tool\b.dll"]);
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].target.path(), r"C:\Tool");
    assert_eq!(doc.cleared[0].removed, 1);
    assert_eq!(doc.unresolved, 0);
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn a_foreign_delete_cancels_a_rename_without_source_credit() {
    let source = v(r"Tool\A");
    let destination = v(r"Temp\D");
    let pending = [
        fixture::name(ROOT, 7, &source),
        fixture::rename(ROOT, 7, &destination),
    ];
    assert!(run(&pending, 0).cleared.is_empty()); // No confirmation before the watch ended.
    let [named, rename] = pending;
    let events = [
        named,
        rename,
        fixture::delete(OTHER, 7, &source),
        fixture::name(ROOT, 7, &destination),
    ];
    let doc = reduce(config(), events.iter().map(Ev::raw), 0, &|t| {
        panic!("the foreign deletion must not queue a probe for {t:?}");
    });
    assert!(doc.created.is_empty() && doc.cleared.is_empty());
}

#[test]
fn a_link_records_its_own_path_immediately() {
    let doc = run(
        &[
            fixture::name(ROOT, 7, &v(r"Tool\original.dll")),
            fixture::link(ROOT, 7, &v(r"Tool\link.dll")),
        ],
        0,
    );
    assert_eq!(doc.created.len(), 1);
    assert_eq!(doc.created[0].target.path(), r"C:\Tool\link.dll");
    assert!(doc.cleared.is_empty());
    assert_eq!(doc.unresolved, 0);
}

#[test]
fn a_rename_consumes_the_name_create() {
    let events = [
        fixture::new_file_with_object(ROOT, &v(r"Tool\a.dll"), false, FILE_OBJECT),
        fixture::name(ROOT, 7, &v(r"Tool\a.dll")),
        fixture::rename_with_object(ROOT, 7, &v(r"Tool\A.dll"), FILE_OBJECT),
        // With no intervening NameCreate, the source of the second rename is unknown.
        fixture::rename(ROOT, 7, &v(r"Temp\a.dll")),
    ];
    let doc = reduce(config(), events.iter().map(Ev::raw), 0, &|t| {
        panic!("no source needs probing: {t:?}");
    });
    assert_eq!(doc.created.len(), 1);
    assert_eq!(doc.created[0].target.path(), r"C:\Tool\a.dll");
    assert!(doc.cleared.is_empty());
}

#[test]
fn renaming_the_created_file_identity_carries_creation_to_the_destination() {
    let doc = run(
        &[
            fixture::new_file_with_object(ROOT, &v(r"Tool\a.dll"), false, FILE_OBJECT),
            fixture::name(ROOT, 7, &v(r"Tool\a.dll")),
            fixture::rename_with_object(ROOT, 7, &v(r"Temp\a.dll"), FILE_OBJECT),
            fixture::name_delete(ROOT, 7, &v(r"Tool\a.dll")),
            fixture::name(ROOT, 7, &v(r"Temp\a.dll")),
        ],
        0,
    );
    assert_eq!(doc.created.len(), 2);
    assert_eq!(doc.created[1].target.path(), r"C:\Temp\a.dll");
    assert!(doc.cleared.is_empty());
}

fn renamed_worker_trace(confirm: bool) -> TraceDoc {
    let stage = v(r"Temp\stage.exe");
    let worker = v(r"Temp\worker.exe");
    let scratch = v(r"Existing\scratch.tmp");
    let mut events = vec![
        fixture::new_file_with_object(ROOT, &stage, false, FILE_OBJECT),
        fixture::name(ROOT, 7, &stage),
        fixture::rename_with_object(ROOT, 7, &worker, FILE_OBJECT),
        fixture::start(ROOT, AU, 80, ROOT, &worker),
    ];
    if confirm {
        events.push(fixture::name(ROOT, 7, &worker));
    }
    events.extend([
        fixture::new_file(AU, &scratch, false),
        fixture::delete(ROOT, 8, &scratch),
    ]);
    run(&events, 0)
}

#[test]
fn a_created_rename_destination_admits_a_helper_before_confirmation() {
    let doc = renamed_worker_trace(true);
    assert_eq!((doc.processes, doc.foreign_children), (2, 0));
    assert!(doc.cleared.is_empty());
    let created: Vec<_> = doc
        .created
        .iter()
        .map(|entry| entry.target.path())
        .collect();
    assert_eq!(
        created,
        [
            r"C:\Temp\stage.exe",
            r"C:\Temp\worker.exe",
            r"C:\Existing\scratch.tmp"
        ]
    );
}

#[test]
fn an_unconfirmed_rename_admits_the_helper_without_crediting_the_destination() {
    let doc = renamed_worker_trace(false);
    assert_eq!((doc.processes, doc.foreign_children), (2, 0));
    assert!(doc.cleared.is_empty());
    let created: Vec<_> = doc
        .created
        .iter()
        .map(|entry| entry.target.path())
        .collect();
    assert_eq!(created, [r"C:\Temp\stage.exe", r"C:\Existing\scratch.tmp"]);
}

fn renamed_viewer_at_creation_limit(spare_slots: usize, confirm: bool) -> TraceDoc {
    use crate::reduce::MAX_TRACKED;

    let mut reducer = Reducer::new(config());
    for i in 1..MAX_TRACKED - spare_slots {
        reducer.push(&fixture::new_file(ROOT, &v(&format!(r"Tool\created-{i}")), false).raw());
    }
    let stage = v(r"Temp\stage.exe");
    let viewer = v(r"ThirdParty\viewer.exe");
    for event in [
        fixture::new_file_with_object(ROOT, &stage, false, FILE_OBJECT),
        fixture::name(ROOT, 7, &stage),
        fixture::rename_with_object(ROOT, 7, &viewer, FILE_OBJECT),
        fixture::start(ROOT, AU, 80, ROOT, &viewer),
    ] {
        reducer.push(&event.raw());
    }
    if confirm {
        reducer.push(&fixture::name(ROOT, 7, &viewer).raw());
    }
    reducer.push(&fixture::delete(AU, 8, &v(r"Other\p")).raw());
    reducer.finish(0, &|t| eq_fold(t.path(), r"C:\ThirdParty\viewer.exe"))
}

#[test]
fn a_full_creation_index_refuses_early_admission_for_a_failed_rename() {
    let doc = renamed_viewer_at_creation_limit(0, false);
    assert_eq!((doc.processes, doc.foreign_children), (1, 1));
    assert!(doc.cleared.is_empty());
    assert_eq!(
        doc.diagnostics.file_attribution_stopped,
        Some(FileAttributionStop::Cap)
    );
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn rename_confirmation_reuses_the_last_creation_slot() {
    let doc = renamed_viewer_at_creation_limit(1, true);
    assert_eq!((doc.processes, doc.foreign_children), (2, 0));
    assert_eq!(doc.diagnostics.file_attribution_stopped, None);
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].target.path(), r"C:\Other");
    assert_eq!(doc.cleared[0].removed, 1);
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn a_foreign_replacement_at_a_created_path_cannot_inherit_creation() {
    let source = v(r"Tool\A");
    let destination = v(r"Temp\D");
    for replacement_key in [8, 7] {
        let events = [
            fixture::new_file_with_object(ROOT, &source, false, FILE_OBJECT),
            fixture::name(ROOT, 7, &source),
            fixture::delete(ROOT, 7, &source),
            fixture::new_file_with_object(OTHER, &source, false, FILE_OBJECT),
            fixture::name(OTHER, replacement_key, &source),
            // Even a member opening the replacement and caching its name gives no creation proof.
            fixture::name(ROOT, replacement_key, &source),
            fixture::rename_with_object(ROOT, replacement_key, &destination, FILE_OBJECT),
            fixture::name_delete(ROOT, replacement_key, &source),
            fixture::name(ROOT, replacement_key, &destination),
        ];
        let doc = run(&events, 0);
        assert_eq!(doc.created.len(), 1);
        assert_eq!(doc.created[0].target.path(), r"C:\Tool\A");
        assert!(doc.cleared.is_empty());
    }
}

#[test]
fn a_created_file_key_loses_inheritance_after_delete_or_an_object_change() {
    let source = v(r"Tool\A");
    let destination = v(r"Temp\D");
    for (deleted, object) in [(true, FILE_OBJECT), (false, FILE_OBJECT + 1)] {
        let mut events = vec![
            fixture::new_file_with_object(ROOT, &source, false, FILE_OBJECT),
            fixture::name(ROOT, 7, &source),
        ];
        if deleted {
            events.push(fixture::delete(OTHER, 7, &source));
        }
        events.extend([
            fixture::rename_with_object(ROOT, 7, &destination, object),
            fixture::name_delete(ROOT, 7, &source),
            fixture::name(ROOT, 7, &destination),
        ]);
        let doc = run(&events, 0);
        assert_eq!(doc.created.len(), 1);
        assert_eq!(doc.created[0].target.path(), r"C:\Tool\A");
        assert!(doc.cleared.is_empty());
    }
}

#[test]
fn a_rename_requires_a_member_name_create_with_the_same_key_and_destination() {
    let source = v(r"Tool\a.dll");
    let destination = v(r"Temp\a.dll");
    for followup in [
        None,
        Some(fixture::name(ROOT, 8, &destination)),
        Some(fixture::name(ROOT, 7, &v(r"Temp\other.dll"))),
        Some(fixture::name(OTHER, 7, &destination)),
    ] {
        let mut events = vec![
            fixture::new_file_with_object(ROOT, &source, false, FILE_OBJECT),
            fixture::name(ROOT, 7, &source),
            fixture::rename_with_object(ROOT, 7, &destination, FILE_OBJECT),
        ];
        events.extend(followup);
        let doc = run(&events, 0);
        assert_eq!(doc.created.len(), 1);
        assert_eq!(doc.created[0].target.path(), r"C:\Tool\a.dll");
        assert!(doc.cleared.is_empty());
    }
}

#[test]
fn only_the_renaming_process_and_thread_can_confirm_creation() {
    let source = v(r"Tool\app.dll");
    let destination = v(r"Temp\app.dll");
    let child = fixture::start(ROOT, AU, 80, ROOT, &v(r"Program Files\Tool\Au_.exe"));
    let created = fixture::new_file_with_object(ROOT, &source, false, FILE_OBJECT);
    let named = fixture::name(ROOT, 7, &source);
    let rename = fixture::rename_with_object(ROOT, 7, &destination, FILE_OBJECT);
    let stop = fixture::stop(ROOT, 50);
    let child_confirmation = fixture::name(AU, 7, &destination);
    let doc = reduce(
        config(),
        [
            child.raw(),
            created.raw(),
            named.raw(),
            rename.raw(),
            stop.raw(),
            child_confirmation.raw(),
        ],
        0,
        &all_gone,
    );
    assert_eq!(doc.processes, 2);
    assert_eq!(doc.created.len(), 1);
    assert_eq!(doc.created[0].target.path(), r"C:\Tool\app.dll");

    // The original thread can supply NameDelete without authorizing a different thread to confirm.
    let deleted = fixture::name_delete(ROOT, 7, &source);
    let confirmation = fixture::name(ROOT, 7, &destination);
    let mut other_thread = confirmation.raw();
    other_thread.tid += 1;
    let doc = reduce(
        config(),
        [
            created.raw(),
            named.raw(),
            rename.raw(),
            deleted.raw(),
            other_thread,
        ],
        0,
        &all_gone,
    );
    assert_eq!(doc.created.len(), 1);
    assert_eq!(doc.created[0].target.path(), r"C:\Tool\app.dll");
}

#[test]
fn a_created_source_still_needs_name_create_at_the_destination() {
    let source = v(r"Tool\app.dll");
    let doc = run(
        &[
            fixture::new_file_with_object(ROOT, &source, false, FILE_OBJECT),
            fixture::name(ROOT, 7, &source),
            fixture::rename_with_object(ROOT, 7, &v(r"Temp\app.dll"), FILE_OBJECT),
            fixture::name_delete(ROOT, 7, &source),
        ],
        0,
    );
    assert_eq!(doc.created.len(), 1);
    assert_eq!(doc.created[0].target.path(), r"C:\Tool\app.dll");
    assert!(doc.cleared.is_empty());
}

#[test]
fn an_intervening_event_for_the_key_cancels_creation_inheritance() {
    let source = v(r"Tool\app.dll");
    let destination = v(r"Temp\a.dll");
    let created = fixture::new_file_with_object(ROOT, &source, false, FILE_OBJECT);
    let old = fixture::name(ROOT, 7, &source);
    let rename = fixture::rename_with_object(ROOT, 7, &destination, FILE_OBJECT);
    let deleted = fixture::name_delete(ROOT, 7, &source);
    let named = fixture::name(ROOT, 7, &destination);
    let foreign = fixture::delete(OTHER, 7, &destination);
    let mut close = foreign.raw();
    close.id = 14; // Close v1 has the same FileKey offset as DeletePath v1.
    close.payload = &foreign.payload[..28];
    let other_name = fixture::name(ROOT, 7, &v(r"Temp\other.dll"));
    for intervening in [other_name.raw(), foreign.raw(), close] {
        let doc = reduce(
            config(),
            [
                created.raw(),
                old.raw(),
                rename.raw(),
                intervening,
                deleted.raw(),
                named.raw(),
            ],
            0,
            &|t| panic!("the pending rename was cancelled: {t:?}"),
        );
        assert!(doc.cleared.is_empty());
        assert_eq!(doc.created.len(), 1);
        assert_eq!(doc.created[0].target.path(), r"C:\Tool\app.dll");
    }
}

#[test]
fn an_unreadable_key_cancels_pending_cached_removal_and_creation() {
    let source = v(r"Tool\original.dll");
    let destination = v(r"Temp\renamed.dll");
    let recovered = fixture::name_delete(ROOT, 7, &source);
    let mut unreadable = recovered.raw();
    unreadable.version += 1;
    let rename = fixture::rename(ROOT, 7, &destination);
    let original_name = fixture::name(ROOT, 7, &source);

    for event in [
        unreadable,
        RawEvent {
            payload: &[],
            ..recovered.raw()
        },
    ] {
        let doc = reduce(
            config(),
            [original_name.raw(), rename.raw(), event, recovered.raw()],
            0,
            &|t| panic!("an unreadable key must disarm the pending source: {t:?}"),
        );
        assert!(doc.cleared.is_empty());

        // This second key is already waiting for NameCreate after a matched NameDelete.
        let created = fixture::new_file_with_object(ROOT, &source, false, FILE_OBJECT);
        let original_name = fixture::name(ROOT, 8, &source);
        let rename_second = fixture::rename_with_object(ROOT, 8, &destination, FILE_OBJECT);
        let delete_second = fixture::name_delete(ROOT, 8, &source);
        let confirm_second = fixture::name(ROOT, 8, &destination);
        let doc = reduce(
            config(),
            [
                created.raw(),
                original_name.raw(),
                rename_second.raw(),
                delete_second.raw(),
                event,
                confirm_second.raw(),
            ],
            0,
            &all_gone,
        );
        assert_eq!(doc.created.len(), 1);
        assert_eq!(doc.created[0].target.path(), r"C:\Tool\original.dll");
    }
}

#[test]
fn a_conflicting_name_delete_discards_both_sources() {
    let stale = v(r"Tool\stale.dll");
    let destination = v(r"Temp\a.dll");
    for created in [false, true] {
        let mut events = Vec::new();
        if created {
            events.push(fixture::new_file_with_object(
                ROOT,
                &stale,
                false,
                FILE_OBJECT,
            ));
        }
        events.extend([
            fixture::name(ROOT, 7, &stale),
            fixture::rename_with_object(ROOT, 7, &destination, FILE_OBJECT),
            fixture::name_delete(ROOT, 7, &v(r"Tool\app.dll")),
            fixture::name(ROOT, 7, &destination),
        ]);
        let doc = reduce(config(), events.iter().map(Ev::raw), 0, &|t| {
            panic!("conflicting sources must not be probed: {t:?}");
        });
        assert!(doc.cleared.is_empty());
        assert_eq!(doc.created.len(), usize::from(created));
    }
}

#[test]
fn an_unmapped_rename_destination_still_checks_for_conflicting_sources() {
    let events = [
        fixture::name(ROOT, 7, &v(r"Tool\stale.dll")),
        fixture::rename(ROOT, 7, r"\Device\Unmapped\renamed.dll"),
        fixture::name_delete(ROOT, 7, &v(r"Other\actual.dll")),
    ];
    let doc = reduce(config(), events.iter().map(Ev::raw), 0, &|t| {
        panic!("conflicting sources must not be probed: {t:?}");
    });
    assert!(doc.cleared.is_empty());
    assert_eq!(doc.unresolved, 1); // The destination is unmapped.
}

#[test]
fn renaming_a_preexisting_directory_cannot_admit_a_child_by_rule_b() {
    let source = v(r"Users\u\Documents\Vendor\projects");
    let dest = v(r"Users\u\Documents\Vendor\projects.bak");
    let doc = run(
        &[
            fixture::name(ROOT, 7, &source),
            fixture::rename(ROOT, 7, &dest),
            fixture::name(ROOT, 7, &dest),
            fixture::start(ROOT, FOX, 80, ROOT, &format!(r"{dest}\unrelated.exe")),
            fixture::new_file(FOX, &v(r"Users\u\unrelated.txt"), false),
        ],
        0,
    );
    assert!(doc.created.is_empty());
    assert_eq!((doc.processes, doc.foreign_children), (1, 1));
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].target.path(), r"C:\Users\u\Documents\Vendor");
}

#[test]
fn deleting_a_rename_destination_counts_only_the_original_child() {
    for moved in [r"Tool\app.dll.old", r"Temp\x.tmp"] {
        let events = [
            fixture::name(ROOT, 7, &v(r"Tool\app.dll")),
            fixture::rename(ROOT, 7, &v(moved)),
            fixture::name(ROOT, 7, &v(moved)),
            fixture::delete(ROOT, 7, &v(&moved.to_ascii_uppercase())),
        ];
        let doc = reduce(config(), events.iter().map(Ev::raw), 0, &|t| {
            assert_eq!(t.path(), r"C:\Tool\app.dll");
            false
        });
        assert!(doc.created.is_empty());
        assert_eq!(doc.cleared.len(), 1);
        assert_eq!(doc.cleared[0].target.path(), r"C:\Tool");
        assert_eq!(doc.cleared[0].removed, 1);
        assert_eq!(doc.validate(), Ok(()));
    }
}

#[test]
fn a_later_move_into_the_source_path_does_not_hide_the_original_removal() {
    let source = v(r"Tool\app.dll");
    let destination = v(r"Temp\app.dll");
    let events = [
        fixture::name(ROOT, 7, &source),
        fixture::rename(ROOT, 7, &destination),
        fixture::rename(ROOT, 8, &source),
        fixture::name_delete(ROOT, 7, &source),
        fixture::name(ROOT, 7, &destination),
        fixture::delete(ROOT, 8, &source),
    ];
    let probes = Cell::new(0);
    let doc = reduce(config(), events.iter().map(Ev::raw), 0, &|t| {
        assert_eq!(t.path(), r"C:\Tool\app.dll");
        probes.set(probes.get() + 1);
        false
    });
    assert_eq!(probes.get(), 1);
    assert!(doc.created.is_empty());
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].target.path(), r"C:\Tool");
    assert_eq!(doc.cleared[0].removed, 1);
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn deleting_under_a_moved_in_or_created_directory_does_not_count() {
    let source = v(r"Old\Folder");
    let destination = v(r"Temp\D");
    let events = [
        fixture::name(ROOT, 7, &source),
        fixture::rename(ROOT, 7, &destination),
        fixture::name(ROOT, 7, &destination),
        fixture::delete(ROOT, 8, &v(r"TEMP\d\p")),
        fixture::new_file(ROOT, &v(r"Tool\made"), true),
        fixture::delete(ROOT, 9, &v(r"Tool\MADE\sub\p")),
        // A matching component prefix is required.
        fixture::delete(ROOT, 10, &v(r"Temp\D-other\p")),
    ];
    let probes = RefCell::new(Vec::new());
    let doc = reduce(config(), events.iter().map(Ev::raw), 0, &|t| {
        probes.borrow_mut().push(t.path().to_owned());
        false
    });
    assert_eq!(
        probes.into_inner(),
        [r"C:\Old\Folder", r"C:\Temp\D-other\p"]
    );
    assert_eq!(doc.cleared.len(), 2);
    assert_eq!(doc.cleared[0].target.path(), r"C:\Old");
    assert_eq!(doc.cleared[1].target.path(), r"C:\Temp\D-other");
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn an_unresolved_creation_or_move_blocks_later_file_removal() {
    let unmappable = r"\??\C:\Temp\D";
    let destination = v(r"Temp\D");
    for unresolved in [
        fixture::rename(ROOT, 7, unmappable),
        fixture::new_file(ROOT, unmappable, false),
        fixture::link(ROOT, 7, unmappable),
    ] {
        let events = [unresolved, fixture::delete(ROOT, 7, &destination)];
        let doc = reduce(config(), events.iter().map(Ev::raw), 0, &all_gone);
        assert!(doc.created.is_empty() && doc.cleared.is_empty());
        assert_eq!((doc.unparsed, doc.unresolved), (0, 2));
        assert_eq!(
            doc.diagnostics.file_attribution_stopped,
            Some(FileAttributionStop::Unresolved)
        );
        assert_eq!(doc.state, TraceState::WatchedWithGaps);
        assert_eq!(doc.validate(), Ok(()));
    }
}

#[test]
fn an_unknown_rename_source_still_marks_its_destination_as_moved_in() {
    let dest = v(r"Temp\x.tmp");
    let doc = run(
        &[
            fixture::rename(ROOT, 7, &dest),
            fixture::delete(ROOT, 7, &dest),
        ],
        0,
    );
    assert!(doc.created.is_empty() && doc.cleared.is_empty());
    assert_eq!(doc.state, TraceState::Watched);
}

#[test]
fn an_unreadable_foreign_name_delete_invalidates_cached_sources_before_a_rename() {
    let source = v(r"Tool\app.dll");
    let mut reducer = Reducer::new(config());
    reducer.push(&fixture::name(ROOT, 7, &source).raw());
    assert_eq!(reducer.memory_used(), Mem::cost(r"C:\Tool\app.dll"));
    let deletion = fixture::name_delete(OTHER, 7, &source);
    let mut unreadable = deletion.raw();
    unreadable.version += 1;
    reducer.push(&unreadable);
    let remaining_charge = reducer.memory_used();
    reducer.push(&fixture::rename(ROOT, 7, &v(r"Temp\app.dll")).raw());
    let doc = reducer.finish(0, &all_gone);
    assert!(doc.created.is_empty() && doc.cleared.is_empty());
    assert_eq!(remaining_charge, 0);
    assert_eq!((doc.state, doc.unparsed), (TraceState::WatchedWithGaps, 1));
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn readable_creates_and_registry_deletes_still_count_after_an_unreadable_file_key() {
    let mut unreadable = fixture::delete(OTHER, 8, &v(r"Other\unrelated.dll"));
    unreadable.payload.truncate(23);
    let created = v(r"Tool\made.dll");
    let destination = v(r"Temp\renamed.dll");
    let existing = v(r"Tool\original.dll");
    let events = [
        unreadable,
        fixture::new_file_with_object(ROOT, &created, false, FILE_OBJECT),
        fixture::name(ROOT, 7, &created),
        fixture::rename_with_object(ROOT, 7, &destination, FILE_OBJECT),
        fixture::name_delete(ROOT, 7, &created),
        fixture::name(ROOT, 7, &destination),
        fixture::delete(ROOT, 7, &destination),
        fixture::name(ROOT, 9, &existing),
        fixture::rename(ROOT, 9, &v(r"Temp\original.dll")),
        fixture::delete(ROOT, 10, &v(r"Tool\plain-delete.dll")),
        fixture::key_open(
            ROOT,
            false,
            0,
            11,
            2,
            "",
            r"\REGISTRY\MACHINE\SOFTWARE\Vendor\OldKey",
        ),
        fixture::key_delete(ROOT, 11, 0),
    ];
    let probes = Cell::new(0);
    let doc = reduce(config(), events.iter().map(Ev::raw), 0, &|t| {
        assert_eq!(t.path(), r"HKLM\SOFTWARE\Vendor\OldKey");
        probes.set(probes.get() + 1);
        false
    });
    assert_eq!(probes.get(), 1);
    assert_eq!(doc.created.len(), 1);
    assert_eq!(doc.created[0].target.path(), r"C:\Tool\made.dll");
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].target.path(), r"HKLM\SOFTWARE\Vendor");
    assert_eq!(doc.cleared[0].removed, 1);
    assert_eq!((doc.state, doc.unparsed), (TraceState::WatchedWithGaps, 1));
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn an_unparsed_member_rename_blocks_later_file_removal_and_rename_evidence() {
    let destination = v(r"Temp\D");
    let rename = fixture::rename(ROOT, 7, &destination);
    let raw = rename.raw();
    let deletion = fixture::delete(ROOT, 7, &destination);
    let source = v(r"Tool\A");
    let created = fixture::new_file_with_object(ROOT, &source, false, FILE_OBJECT);
    let named = fixture::name(ROOT, 8, &source);
    let later_destination = v(r"Temp\B");
    let rename_created = fixture::rename_with_object(ROOT, 8, &later_destination, FILE_OBJECT);
    let confirm = fixture::name(ROOT, 8, &later_destination);
    for (bad, unreadable) in [
        (
            RawEvent {
                payload: &raw.payload[..23],
                ..raw
            },
            1,
        ),
        (
            RawEvent {
                payload: &raw.payload[..24],
                ..raw
            },
            0,
        ),
        (
            RawEvent {
                payload: &raw.payload[..40],
                ..raw
            },
            0,
        ),
        (
            RawEvent {
                payload: &raw.payload[..raw.payload.len() - 2],
                ..raw
            },
            0,
        ),
        (
            RawEvent {
                version: raw.version + 1,
                ..raw
            },
            1,
        ),
    ] {
        let doc = reduce(
            config(),
            [
                bad,
                deletion.raw(),
                created.raw(),
                named.raw(),
                rename_created.raw(),
                confirm.raw(),
            ],
            0,
            &all_gone,
        );
        assert!(doc.cleared.is_empty());
        assert_eq!(doc.created.len(), 1);
        assert_eq!(doc.created[0].target.path(), r"C:\Tool\A");
        assert_eq!((doc.unparsed, doc.unresolved), (1, 1));
        assert_eq!(doc.diagnostics.unreadable_file_keys, unreadable);
        assert_eq!(doc.diagnostics.unparsed_file_events, 1);
        assert_eq!(doc.state, TraceState::WatchedWithGaps);
        assert_eq!(doc.validate(), Ok(()));
    }
}

#[test]
fn name_notifications_invalidate_a_reused_file_key() {
    let key = 0xffff_b58d_1229_1170;
    let old = fixture::name(ROOT, key, &v(r"old\first-dir"));
    let renamed = fixture::rename(ROOT, key, &v(r"new\second-dir"));
    let foreign = fixture::name(OTHER, key, &v(r"new\private-dir"));
    let mut foreign_key_only = foreign.raw();
    foreign_key_only.payload = &foreign.payload[..8];
    let member_delete = fixture::name_delete(ROOT, key, &v(r"old\first-dir"));
    let mut foreign_delete = member_delete.raw();
    foreign_delete.pid = OTHER;
    foreign_delete.payload = &member_delete.payload[..8];
    for notification in [
        foreign.raw(),
        foreign_key_only,
        member_delete.raw(),
        foreign_delete,
    ] {
        let doc = reduce(
            config(),
            [old.raw(), notification, renamed.raw()],
            0,
            &|t| {
                panic!("a reused file key must not probe a source: {t:?}");
            },
        );
        assert!(doc.cleared.is_empty() && doc.created.is_empty());
        assert_eq!(
            (doc.state, doc.unparsed, doc.unresolved),
            (TraceState::Watched, 0, 0)
        );
    }
}

#[test]
fn a_foreign_rename_invalidates_the_cached_source() {
    let old = fixture::name(ROOT, 7, &v(r"Tool\a.dll"));
    let foreign = fixture::rename(OTHER, 7, &v(r"private\b.dll"));
    let mut foreign_key_only = foreign.raw();
    foreign_key_only.payload = &foreign.payload[..24];
    let renamed = fixture::rename(ROOT, 7, &v(r"Tool\c.dll"));
    let doc = reduce(
        config(),
        [old.raw(), foreign_key_only, renamed.raw()],
        0,
        &|t| {
            panic!("a foreign rename must not leave a source cached: {t:?}");
        },
    );
    assert!(doc.cleared.is_empty() && doc.created.is_empty());
    assert_eq!((doc.unparsed, doc.unresolved), (0, 0));
}

#[test]
fn only_proven_absence_counts_for_a_disposition_request() {
    let docs = |exists: &dyn Fn(&TraceTarget) -> bool| {
        let events = [
            fixture::delete(ROOT, 1, &v(r"Users\u\Documents\Vendor\Projects")),
            fixture::delete(ROOT, 2, &v(r"Users\u\Documents\Vendor\a.txt")),
            // The VM logged just the request for a set-then-cleared disposition.
            fixture::disposition(ROOT, 3, &v(r"Users\u\Documents\Vendor\b.txt"), 64, 0),
            fixture::disposition(ROOT, 4, &v(r"Users\u\Documents\Vendor\c.txt"), 13, 0),
            fixture::disposition(ROOT, 5, &v(r"Users\u\Documents\Vendor\d.txt"), 99, 0),
            // A nonzero ExtraInformation field cannot override the probe either.
            fixture::disposition(ROOT, 6, &v(r"Users\u\Documents\Vendor\e.txt"), 64, 2),
        ];
        let doc = reduce(config(), events.iter().map(Ev::raw), 0, exists);
        assert_eq!(doc.validate(), Ok(()));
        doc
    };
    let doc = docs(&|t: &TraceTarget| {
        // Projects still holds files, b.txt and c.txt survived the clears.
        t.path().ends_with("Projects")
            || t.path().ends_with(r"\b.txt")
            || t.path().ends_with(r"\c.txt")
    });
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].target.path(), r"C:\Users\u\Documents\Vendor");
    assert_eq!(doc.cleared[0].removed, 2, "a.txt and e.txt are absent");
    assert_eq!(doc.unresolved, 1, "class 99");
    // Nothing gone: no entry at all.
    let doc = docs(&|_: &TraceTarget| true);
    assert!(doc.cleared.is_empty());
}

/// Review S6: a v1 file event issued by another thread than the one that logged it is not
/// attributed to the logging process.
#[test]
fn a_file_event_issued_by_another_thread_is_unresolved() {
    let path = v(r"Users\u\x.txt");
    let mut r = Reducer::new(config());
    r.push(&fixture::name(ROOT, 7, &v(r"Users\u\old.txt")).raw());
    for event in [
        fixture::new_file(ROOT, &path, false),
        fixture::delete(ROOT, 7, &path),
        fixture::rename(ROOT, 7, &path),
        fixture::link(ROOT, 7, &path),
    ] {
        let mut raw = event.raw();
        raw.tid += 1;
        r.push(&raw);
    }
    let doc = r.finish(0, &all_gone);
    assert!(doc.created.is_empty() && doc.cleared.is_empty());
    assert_eq!(doc.unresolved, 4);
}

fn replay_vm(recording: &[u8], exists: &dyn Fn(&TraceTarget) -> bool) -> TraceDoc {
    let mut reader = Reader::new(recording).unwrap();
    let events = reader.read_all().unwrap();
    let mut config = config();
    config.devices.clone_from(&reader.header().devices);
    if let Root::Known { pid, .. } = &mut config.root {
        // These excerpts only contain file events of the recording's workload process.
        *pid = events[0].pid;
    }
    let doc = reduce(config, events.iter().map(|e| e.raw()), 0, exists);
    assert_eq!(doc.validate(), Ok(()));
    assert_eq!(
        (doc.state, doc.unparsed, doc.unresolved),
        (TraceState::Watched, 0, 0)
    );
    doc
}

#[test]
fn vm_disposition_requests_reconcile_with_dispo_json() {
    let probes = Cell::new(0);
    let doc = replay_vm(include_bytes!("../fixtures/vm-dispositions.rec"), &|t| {
        probes.set(probes.get() + 1);
        // dispo.json (run 2) marks cases a, c and j as present after their dispositions were
        // cleared. Each other case in this excerpt was absent before the probe's cleanup.
        matches!(
            t.path().rsplit('\\').next().unwrap(),
            "a-ex-set-then-clear.txt"
                | "c-legacy-set-then-clear.txt"
                | "j-ex-set-then-clear-posix.txt"
        )
    });
    assert_eq!(probes.get(), 9);
    assert!(doc.created.is_empty());
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].target.path(), r"C:\m5dispo");
    assert_eq!(doc.cleared[0].removed, 6);
}

#[test]
fn vm_replay_keeps_rename_sources_and_creates_the_link() {
    let probes = RefCell::new(Vec::new());
    let doc = replay_vm(include_bytes!("../fixtures/vm-renames-links.rec"), &|t| {
        probes
            .borrow_mut()
            .push(t.path().rsplit('\\').next().unwrap().to_owned());
        false
    });
    let dir = r"C:\cr\out\m5\probe-a\m5probe-work\d";
    let paths: Vec<_> = doc
        .created
        .iter()
        .map(|c| c.target.path().strip_prefix(dir).unwrap())
        .collect();
    assert_eq!(paths, [r"\c.txt"]);
    // b.txt is the first rename's destination. Its next rename does not clear another child.
    assert_eq!(probes.into_inner(), ["a.txt", "x.txt"]);
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].target.path(), dir);
    assert_eq!(doc.cleared[0].removed, 2);
}

#[test]
fn vm_replay_leaves_the_preopened_notepad_plus_plus_dll_uncounted() {
    // Synthetic payloads transcribed from the decoded m5-vm-3 broker etlsum.json.
    // The broker's raw ETW stream was not retained in replayable form.
    let doc = replay_vm(include_bytes!("../fixtures/vm-npp-rename.rec"), &|t| {
        panic!("the uncached DLL source must not be probed: {t:?}")
    });
    assert!(doc.created.is_empty() && doc.cleared.is_empty());
}

#[test]
fn a_full_rename_source_cache_leaves_room_for_changes() {
    let mut reducer = Reducer::new(config());
    let long = v(&"a".repeat(30_000));
    let mut event = fixture::name(ROOT, 1, &long);
    reducer.push(&event.raw());
    let one_name = reducer.memory_used();
    assert!(one_name >= 30_000);
    reducer.push(&event.raw());
    assert_eq!(reducer.memory_used(), one_name);

    let refused_key = (MAX_FILE_NAME_MEMORY / one_name + 1) as u64;
    for key in 2..refused_key {
        event.payload[..8].copy_from_slice(&key.to_le_bytes());
        reducer.push(&event.raw());
    }
    assert!(reducer.memory_used() <= MAX_FILE_NAME_MEMORY);
    assert!(reducer.memory_used() + one_name > MAX_FILE_NAME_MEMORY);
    event.payload[..8].copy_from_slice(&refused_key.to_le_bytes());
    reducer.push(&event.raw());
    reducer.push(&fixture::rename(ROOT, refused_key, &long).raw());
    reducer.push(&fixture::new_file(ROOT, &v(r"Tool\new.dll"), false).raw());
    reducer.push(&fixture::delete(ROOT, 1, &v(r"Tool\old.dll")).raw());
    let doc = reducer.finish(0, &|t| {
        panic!("a refused cache entry must block the probe for {t:?}")
    });
    assert_eq!(
        (doc.state, doc.unresolved),
        (TraceState::WatchedWithGaps, 1)
    );
    assert_eq!(
        doc.diagnostics.file_attribution_stopped,
        Some(FileAttributionStop::Cap)
    );
    assert_eq!(doc.created.len(), 1);
    assert_eq!(doc.created[0].target.path(), r"C:\Tool\new.dll");
    assert!(doc.cleared.is_empty());
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn evicted_sources_are_uncounted_and_later_cached_sources_still_work() {
    let mut reducer = Reducer::new(config());
    reducer.push(&fixture::name(ROOT, 7, &v(r"Tool\A")).raw());
    let relative = format!(r"Temp\{}", "x".repeat(30_000));
    let long = v(&relative);
    let cost = Mem::cost(&format!(r"C:\{relative}"));
    let mut filler = fixture::name(ROOT, 10, &long);
    let count = (MAX_FILE_NAME_MEMORY - reducer.memory_used()) / cost;
    for key in 10..10 + count as u64 {
        filler.payload[..8].copy_from_slice(&key.to_le_bytes());
        reducer.push(&filler.raw());
    }
    assert!(reducer.memory_used() + cost > MAX_FILE_NAME_MEMORY);
    // A moved-in path of that size evicts the cached names, including A.
    reducer.push(&fixture::rename(ROOT, 8, &long).raw());
    assert!(reducer.memory_used() < 3 * cost);
    for event in [
        fixture::rename(ROOT, 7, &v(r"Temp\D")),
        fixture::name_delete(ROOT, 7, &v(r"Tool\C")),
        fixture::name(ROOT, 9, &v(r"Tool\cached")),
        fixture::rename(ROOT, 9, &v(r"Temp\cached")),
        fixture::name_delete(ROOT, 9, &v(r"Tool\cached")),
        fixture::name(ROOT, 9, &v(r"Temp\cached")),
    ] {
        reducer.push(&event.raw());
    }
    let doc = reducer.finish(0, &|t| {
        assert_eq!(t.path(), r"C:\Tool\cached");
        false
    });
    assert!(doc.diagnostics.is_empty());
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].target.path(), r"C:\Tool");
    assert_eq!(doc.cleared[0].removed, 1);
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn a_full_moved_in_cache_cannot_overstate_file_removals() {
    let mut reducer = Reducer::new(config());
    let long = "x".repeat(30_000);
    for i in 0..=MAX_FILE_NAME_MEMORY / long.len() {
        let path = v(&format!(r"Temp\{long}{i}"));
        reducer.push(&fixture::rename(ROOT, 1, &path).raw());
    }
    assert!(reducer.memory_used() <= MAX_FILE_NAME_MEMORY);
    reducer.push(&fixture::delete(ROOT, 2, &v(r"Temp\gone")).raw());
    reducer.push(&fixture::new_file(ROOT, &v(r"Temp\made"), false).raw());
    reducer.push(
        &fixture::key_open(
            ROOT,
            false,
            0,
            3,
            2,
            "",
            r"\REGISTRY\MACHINE\SOFTWARE\Vendor\Key",
        )
        .raw(),
    );
    reducer.push(&fixture::key_delete(ROOT, 3, 0).raw());
    let doc = reducer.finish(0, &|t| {
        panic!("the tracking cap must block the probe for {t:?}")
    });
    assert_eq!(
        (doc.state, doc.unresolved),
        (TraceState::WatchedWithGaps, 2)
    );
    assert_eq!(
        doc.diagnostics.file_attribution_stopped,
        Some(FileAttributionStop::Cap)
    );
    assert_eq!(doc.created.len(), 1);
    assert!(doc.cleared.is_empty());
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn the_created_entry_cap_cannot_turn_a_member_creation_into_a_preexisting_removal() {
    use crate::reduce::MAX_TRACKED;

    let mut reducer = Reducer::new(config());
    for i in 0..MAX_TRACKED {
        let path = v(&format!(r"Tool\created-{i}"));
        reducer.push(&fixture::new_file(ROOT, &path, false).raw());
    }
    let refused = v(r"Tool\refused");
    reducer.push(&fixture::new_file(ROOT, &refused, false).raw());
    reducer.push(&fixture::delete(ROOT, 7, &refused).raw());
    let doc = reducer.finish(0, &all_gone);
    assert!(doc.cleared.is_empty());
    assert!(doc.omitted.created > 0);
    assert_eq!(doc.unresolved, 1);
    assert_eq!(
        doc.diagnostics.file_attribution_stopped,
        Some(FileAttributionStop::Cap)
    );
    assert_eq!(doc.state, TraceState::WatchedWithGaps);
    assert_eq!(doc.validate(), Ok(()));
}

#[test]
fn the_created_entry_cap_suppresses_registry_key_and_value_removals() {
    use crate::reduce::MAX_TRACKED;

    for prior_stop in [false, true] {
        let mut reducer = Reducer::new(config());
        if prior_stop {
            reducer.push(&fixture::new_file(ROOT, r"\??\C:\Temp\unknown", false).raw());
        }
        for i in 0..MAX_TRACKED {
            let path = v(&format!(r"Tool\created-{i}"));
            reducer.push(&fixture::new_file(ROOT, &path, false).raw());
        }
        for event in [
            fixture::key_open(
                ROOT,
                true,
                0,
                7,
                1,
                "",
                r"\REGISTRY\MACHINE\SOFTWARE\Tool\K",
            ),
            fixture::value_delete(ROOT, 7, "v", 0),
            fixture::key_delete(ROOT, 7, 0),
        ] {
            reducer.push(&event.raw());
        }
        let doc = reducer.finish(0, &all_gone);
        assert!(doc.cleared.is_empty());
        assert!(doc.omitted.created > 0);
        assert_eq!(doc.unresolved, 2 + u64::from(prior_stop));
        let first_reason = if prior_stop {
            FileAttributionStop::Unresolved
        } else {
            FileAttributionStop::Cap
        };
        assert_eq!(doc.diagnostics.file_attribution_stopped, Some(first_reason));
        assert_eq!(doc.validate(), Ok(()));
    }
}

/// Review B1: hostile volumes of long names stay within the memory budget; past it the reducer
/// counts instead of storing, and the trace has a gap.
#[test]
fn memory_stays_bounded_under_hostile_volumes() {
    // Opens of a 32 000-character key, each a different object: 20 000 of them would need 640 MB
    // (the review's 100 000, 3 GB).
    let mut r = Reducer::new(config());
    let key = format!(r"\REGISTRY\MACHINE\SOFTWARE\{}", "k".repeat(32_000));
    let mut e = fixture::key_open(ROOT, false, 0, 1, 2, "", &key);
    for object in 1..=20_000u64 {
        e.payload[8..16].copy_from_slice(&object.to_le_bytes());
        r.push(&e.raw());
    }
    assert!(r.memory_used() <= MAX_MEMORY, "{}", r.memory_used());
    let doc = r.finish(0, &all_gone);
    assert_eq!(doc.validate(), Ok(()));
    assert_eq!(doc.state, TraceState::WatchedWithGaps);

    // New files in a 30 000-character folder, then as many deletes there: 20 000 of each would
    // need 2.4 GB stored once (the review's 80 000, 4.8 GB stored twice).
    let mut r = Reducer::new(config());
    let dir = v(&"d".repeat(30_000));
    for kind in 0..2 {
        let name = format!(r"{dir}\f000000");
        let mut e = if kind == 0 {
            fixture::new_file(ROOT, &name, false)
        } else {
            fixture::delete(ROOT, 1, &format!(r"{dir}\g000000"))
        };
        // The six digits sit before the closing NUL: 7 UTF-16 units from the end.
        let at = e.payload.len() - 2 - 12;
        for i in 0..20_000u32 {
            for (k, d) in format!("{i:06}").encode_utf16().enumerate() {
                e.payload[at + 2 * k..at + 2 * k + 2].copy_from_slice(&d.to_le_bytes());
            }
            r.push(&e.raw());
        }
    }
    assert!(r.memory_used() <= MAX_MEMORY, "{}", r.memory_used());
    let doc = r.finish(0, &all_gone);
    assert_eq!(doc.validate(), Ok(()));
    assert_eq!(doc.state, TraceState::WatchedWithGaps);
    assert!(doc.omitted.created > 0);
}

#[test]
fn removing_what_the_tree_made_counts_nothing() {
    let doc = run(
        &[
            fixture::new_file(ROOT, &v(r"Users\u\AppData\Local\Temp\t.tmp"), false),
            fixture::delete(ROOT, 1, &v(r"Users\u\AppData\Local\Temp\t.tmp")),
            fixture::key_open(ROOT, true, 0, 0xA, 1, "", r"\REGISTRY\MACHINE\SOFTWARE\Tmp"),
            fixture::value_delete(ROOT, 0xA, "v", 0),
            fixture::key_delete(ROOT, 0xA, 0),
        ],
        0,
    );
    assert!(doc.cleared.is_empty(), "{:?}", doc.cleared);
    assert_eq!(
        doc.created.len(),
        2,
        "kept: X-TRACE checks that a target still exists"
    );
}

/// T7 and DECISIONS F1: odd names are dropped into `unresolved`, one by one, and the document stays
/// valid: NUL inside a name, `..`, other devices, an application hive, `HKU\.DEFAULT`, a C1 control,
/// a name of 32 768 characters.
#[test]
fn odd_names_are_unresolved_and_never_void_the_trace() {
    let long = format!(r"{VOL}\{}", "a".repeat(32_768));
    let mut events = nsis();
    // Before Au_.exe stops (the last event).
    let au_stop = events.pop().unwrap();
    let names = [
        v(r"Users\u\..\Public\x.txt"),
        v(r"Users\u\a\\b.txt"),
        v("Users\\u\\a\u{85}b.txt"),
        v(r"Users\u\file.txt:stream"),
        r"\Device\HarddiskVolume9\x.txt".to_owned(),
        r"\Device\Mup\server\share\x.txt".to_owned(),
        r"\??\C:\x.txt".to_owned(),
        r"\Device\HarddiskVolume30\x.txt".to_owned(),
        long,
    ];
    for name in &names {
        events.push(fixture::new_file(AU, name, false));
    }
    for key in [
        r"\REGISTRY\USER\.DEFAULT\Software\X",
        r"\REGISTRY\A\{x}\Y",
        r"\REGISTRY\WC\Silo\Y",
        r"\REGISTRY\MACHINE",
        "\\REGISTRY\\MACHINE\\SOFTWARE\\a\u{1}b",
    ] {
        events.push(fixture::key_open(AU, true, 0, 0x77, 1, "", key));
    }
    // A NUL inside a name: the event does not fill its layout, so it is unparsed, not shortened.
    events.push(fixture::new_file(
        AU,
        &format!("{}\u{0}x", v(r"Program Files")),
        false,
    ));
    // The longest name that maps (`C:\` and 32 764 characters) is kept.
    let longest = format!(r"{VOL}\{}", "b".repeat(32_764));
    events.push(fixture::new_file(AU, &longest, false));
    events.push(au_stop);
    let doc = run(&events, 0);
    let clean = run(&nsis(), 0);
    assert_eq!(doc.unresolved, clean.unresolved + 14);
    assert_eq!(doc.unparsed, 1);
    assert_eq!(doc.created.len(), clean.created.len() + 1);
    assert_eq!(
        doc.created.last().unwrap().target.path().chars().count(),
        32_767
    );
    assert_eq!(doc.cleared, clean.cleared);
}

/// T7: every layout, truncated at every length, grown, filled with random bytes or far over size,
/// with every pointer size, from a member of the tree: never a panic, each counted `unparsed` or
/// read, and the document is valid.
#[test]
fn truncated_grown_and_oversized_payloads_never_panic() {
    let mut r = Reducer::new(config());
    let mut rng = Rng(42);
    let mut pushed = 0u64;
    for layout in LAYOUTS {
        let good = fixture::payload(layout, 8, &fixture::sample_values(layout));
        let mut variants: Vec<Vec<u8>> = (0..good.len()).map(|n| good[..n].to_vec()).collect();
        let mut grown = good.clone();
        grown.extend_from_slice(&[0x41, 0]);
        variants.push(grown);
        variants.push(vec![0xFF; 1 << 20]);
        variants.push(vec![0; 1 << 20]);
        variants.push((0..70_000).map(|_| rng.byte()).collect());
        for p in &variants {
            for size in [0u8, 4, 8, 255] {
                let raw = fixture::raw(layout, AU, size, p);
                let _ = crate::decode(&raw);
                // As a member's event (the root's id), so it reaches the decoder.
                let raw = fixture::raw(layout, ROOT, size, p);
                r.push(&raw);
                pushed += 1;
            }
        }
    }
    let doc = r.finish(0, &all_gone);
    assert_eq!(doc.validate(), Ok(()));
    assert!(doc.unparsed > 0 && doc.unparsed <= pushed);
}

/// T7: a fuzz-style loop over random and mutated payloads of every layout and of unknown versions,
/// with a deterministic generator: never a panic, the document always valid.
#[test]
fn random_payloads_never_panic() {
    let mut rng = Rng(0x5EED_1234_ABCD_0001);
    for round in 0..4 {
        let mut r = Reducer::new(config());
        for _ in 0..25_000 {
            let layout = &LAYOUTS[rng.below(LAYOUTS.len())];
            let mut p = fixture::payload(layout, 8, &fixture::sample_values(layout));
            match rng.below(6) {
                0 => {
                    let n = rng.below(256);
                    p = (0..n).map(|_| rng.byte()).collect();
                }
                1 => {
                    for _ in 0..1 + rng.below(4) {
                        if !p.is_empty() {
                            let at = rng.below(p.len());
                            p[at] = rng.byte();
                        }
                    }
                }
                2 => {
                    let cut = rng.below(p.len() + 1);
                    p.truncate(cut);
                }
                3 => {
                    // A random name of random characters, NULs and separators included.
                    let name: String = (0..rng.below(40))
                        .map(|_| ['\\', 'a', '.', ':', '\u{0}', 'Ü', '\u{85}', '/'][rng.below(8)])
                        .collect();
                    let full = format!(r"{VOL}\{name}");
                    p = fixture::payload(
                        layout,
                        8,
                        &[
                            ("FileName", V::S(&full)),
                            ("FilePath", V::S(&full)),
                            ("ImageName", V::S(&full)),
                            ("RelativeName", V::S(&format!(r"\REGISTRY\MACHINE\{name}"))),
                            ("ProcessID", V::N(u64::from(ROOT + rng.below(4) as u32))),
                            (
                                "ParentProcessID",
                                V::N(u64::from(ROOT + rng.below(4) as u32)),
                            ),
                            ("Disposition", V::N(1)),
                            ("ExtraInformation", V::N(1)),
                            ("KeyObject", V::N(rng.below(8) as u64)),
                        ],
                    );
                }
                _ => {}
            }
            let pid = [ROOT, AU, CMD, OTHER][rng.below(4)];
            let mut raw = fixture::raw(layout, pid, [4, 8, 8, 8, 3][rng.below(5)], &p);
            if rng.below(10) == 0 {
                raw.version = rng.byte();
            }
            r.push(&raw);
        }
        let doc = r.finish(rng.below(3) as u64, &all_gone);
        assert_eq!(doc.validate(), Ok(()), "round {round}");
    }
}

/// The caps: at most `MAX_TRACE_ENTRIES` per list and `MAX_TRACE_BYTES` as JSON, the rest in
/// `omitted`, `cleared` filled first.
#[test]
fn the_entry_and_byte_caps_are_kept() {
    let mut r = Reducer::new(config());
    for i in 0..(MAX_TRACE_ENTRIES + 5) {
        r.push(&fixture::new_file(ROOT, &v(&format!(r"T\f{i}")), false).raw());
    }
    let doc = r.finish(0, &all_gone);
    assert_eq!(doc.validate(), Ok(()));
    assert_eq!(doc.created.len(), MAX_TRACE_ENTRIES);
    assert_eq!(doc.omitted.created, 5);
    assert_eq!(
        doc.state,
        TraceState::Watched,
        "left-out created entries are no gap"
    );

    // Long names: the byte cap binds far before the entry cap.
    let mut r = Reducer::new(config());
    let long = "x".repeat(30_000);
    for i in 0..100 {
        r.push(&fixture::delete(ROOT, i, &v(&format!(r"D{i:03}{long}\f"))).raw());
        r.push(&fixture::new_file(ROOT, &v(&format!(r"C{i:03}{long}")), false).raw());
    }
    let doc = r.finish(0, &all_gone);
    assert_eq!(doc.validate(), Ok(()));
    assert!(doc.json_len_bound() <= MAX_TRACE_BYTES);
    assert!(serde_json::to_vec(&doc).unwrap().len() <= MAX_TRACE_BYTES);
    assert_eq!(doc.cleared.len() as u64 + doc.omitted.cleared, 100);
    assert_eq!(doc.created.len() as u64 + doc.omitted.created, 100);
    // Cleared first, up to the reserve; the reserve (1 MiB, about 17 such names) is created's.
    assert!(doc.cleared.len() > 40, "{}", doc.cleared.len());
    assert!(doc.omitted.cleared > 0);
    assert!(doc.created.len() >= 15, "{}", doc.created.len());
    assert_eq!(
        doc.state,
        TraceState::WatchedWithGaps,
        "a left-out cleared entry is a gap"
    );
}

#[test]
fn the_busiest_image_is_the_one_named() {
    let doc = run(
        &[
            fixture::start(ROOT, CMD, 70, ROOT, &v(r"Windows\System32\cmd.exe")),
            fixture::delete(ROOT, 1, &v(r"Program Files\Tool\a")),
            fixture::delete(CMD, 2, &v(r"Program Files\Tool\b")),
            fixture::delete(CMD, 3, &v(r"Program Files\Tool\c")),
        ],
        0,
    );
    assert_eq!(
        (doc.cleared[0].removed, doc.cleared[0].by.as_str()),
        (3, "cmd.exe")
    );
    // A tie goes to the first seen.
    let doc = run(
        &[
            fixture::start(ROOT, CMD, 70, ROOT, &v(r"Windows\System32\cmd.exe")),
            fixture::delete(ROOT, 1, &v(r"Program Files\Tool\a")),
            fixture::delete(CMD, 2, &v(r"Program Files\Tool\b")),
        ],
        0,
    );
    assert_eq!(doc.cleared[0].by, "uninst.exe");
}

/// xorshift64*: deterministic, no crate.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

#[test]
fn pending_removals_bound_the_number_of_end_of_watch_probes() {
    use crate::reduce::MAX_REMOVALS;

    let mut reducer = Reducer::new(config());
    for i in 0..MAX_REMOVALS - 1 {
        reducer.push(&fixture::delete(ROOT, i as u64, &v(&format!(r"leftovers\{i}"))).raw());
    }
    for i in MAX_REMOVALS - 1..=MAX_REMOVALS {
        reducer.push(&fixture::name(ROOT, i as u64, &v(&format!(r"leftovers\{i}"))).raw());
        reducer.push(&fixture::rename(ROOT, i as u64, &v(&format!(r"moved\{i}"))).raw());
        reducer.push(&fixture::name(ROOT, i as u64, &v(&format!(r"moved\{i}"))).raw());
    }
    let probes = Cell::new(0);
    let doc = reducer.finish(0, &|_| {
        probes.set(probes.get() + 1);
        false
    });
    assert_eq!(probes.get(), MAX_REMOVALS);
    assert_eq!(doc.cleared[0].removed as usize, MAX_REMOVALS);
    assert_eq!(doc.unresolved, 1);
    assert_eq!(doc.state, TraceState::WatchedWithGaps);
    assert_eq!(doc.validate(), Ok(()));
}
