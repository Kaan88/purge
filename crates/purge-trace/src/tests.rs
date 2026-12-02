//! Whole streams through the reducer: the made-up NSIS uninstall reduced to a golden document, and
//! the cases of T2 (foreign events), T3 (the tree) and T7 (hostile payloads, never a panic).

use purge_model::{
    FileTime, MAX_TRACE_BYTES, MAX_TRACE_ENTRIES, TraceDoc, TraceReason, TraceRoute, TraceState,
    TraceTarget,
};
use serde_json::json;

use crate::fixture::{self, Ev, V};
use crate::layouts::{KERNEL_FILE, KERNEL_PROCESS, KERNEL_REGISTRY, LAYOUTS};
use crate::raw::{Guid, RawEvent};
use crate::reduce::{Config, Reducer, reduce};
use crate::store::{MAX_MEMORY, eq_fold};
use crate::tree::{Root, Rules};

const VOL: &str = r"\Device\HarddiskVolume3";
const ROOT: u32 = 1000;
const AU: u32 = 1001;
const CMD: u32 = 1002;
const FOX: u32 = 1003;
const OTHER: u32 = 5000;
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
        // cmd /c del, a helper: its removal counts.
        fixture::start(AU, CMD, 70, AU, &v(r"Windows\System32\cmd.exe")),
        fixture::delete(CMD, 10, &v(r"Program Files\Tool\service.log")),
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
    let doc = run(&nsis(), 0);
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
            {"target": {"type": "Path", "path": r"C:\Program Files\Tool"}, "removed": 5,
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
        (TraceState::Watched, 3 + 12, 3)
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

/// T2: 10 000 events of processes outside the tree, of every kind (unknown versions and broken
/// payloads among them), change nothing, not even a count.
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
            e.payload.truncate(cut);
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
                (KERNEL_FILE, 11),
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

/// T3: `cmd /c del` is a helper: what it removes is recorded.
#[test]
fn a_helper_child_is_in_the_tree() {
    let doc = run(
        &[
            fixture::start(ROOT, CMD, 70, ROOT, &v(r"Windows\SysWOW64\cmd.exe")),
            fixture::delete(CMD, 1, &v(r"Program Files\Tool\a.dll")),
        ],
        0,
    );
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].by, "cmd.exe");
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

/// Review S2: a rename records neither name (counted unresolved) until the VM settles which name
/// `RenamePath` carries.
#[test]
fn a_rename_records_neither_name() {
    let doc = run(
        &[
            fixture::rename(ROOT, 7, &v(r"Program Files\Tool\a.dll")),
            fixture::name(ROOT, 7, &v(r"Users\u\AppData\Local\Temp\a.dll.del")),
        ],
        0,
    );
    assert!(doc.created.is_empty() && doc.cleared.is_empty());
    assert_eq!(doc.unresolved, 1);
}

/// Review S1: a hard link's new name is the `NameCreate` of the same file on the same thread
/// before that thread's next file operation; the wait ends there, or when the process stops, so a
/// later open is never taken for a creation.
#[test]
fn a_link_waits_for_its_name_only_on_its_thread_and_briefly() {
    let doc = run(
        &[
            fixture::link(ROOT, 7, &v(r"Program Files\Tool\a.dll")),
            fixture::name(ROOT, 7, &v(r"Program Files\Tool\a.dll")),
            fixture::name(ROOT, 9, &v(r"Users\u\other.txt")),
            fixture::name(ROOT, 7, &v(r"Users\u\a-link.dll")),
        ],
        0,
    );
    assert_eq!(doc.created.len(), 1);
    assert_eq!(doc.created[0].target.path(), r"C:\Users\u\a-link.dll");
    assert_eq!(doc.unresolved, 0);
    let mut other_thread = fixture::name(ROOT, 7, &v(r"Users\u\b.dll"));
    other_thread.pid = CMD; // logged by another thread (and process): not the link's name
    let doc = run(
        &[
            fixture::start(ROOT, CMD, 70, ROOT, &v(r"Windows\System32\cmd.exe")),
            fixture::link(ROOT, 7, &v(r"Program Files\Tool\a.dll")),
            other_thread,
            // The thread's next file operation ends the wait.
            fixture::new_file(ROOT, &v(r"Users\u\made.txt"), false),
            fixture::name(ROOT, 7, &v(r"Users\u\opened-later.dll")),
            // And so does the process's stop.
            fixture::link(CMD, 8, &v(r"Program Files\Tool\b.dll")),
            fixture::stop(CMD, 70),
        ],
        0,
    );
    let paths: Vec<&str> = doc.created.iter().map(|c| c.target.path()).collect();
    assert_eq!(paths, [r"C:\Users\u\made.txt"]);
    assert_eq!(doc.unresolved, 2);
}

/// Review S3: a file, folder or key counts as removed only if it is gone at the end; a delete taken
/// back does not count (class 13 `FALSE`, class 64 without bit 0), one set again does; an unknown
/// class is unresolved.
#[test]
fn only_what_is_gone_counts_and_a_take_back_uncounts() {
    let docs = |exists: &dyn Fn(&TraceTarget) -> bool| {
        let events = [
            fixture::delete(ROOT, 1, &v(r"Users\u\Documents\Vendor\Projects")),
            fixture::delete(ROOT, 2, &v(r"Users\u\Documents\Vendor\a.txt")),
            fixture::disposition(ROOT, 3, &v(r"Users\u\Documents\Vendor\b.txt"), 64, 0x3),
            fixture::disposition(ROOT, 3, &v(r"Users\u\Documents\Vendor\b.txt"), 64, 0x2),
            fixture::disposition(ROOT, 4, &v(r"Users\u\Documents\Vendor\c.txt"), 13, 1),
            fixture::disposition(ROOT, 4, &v(r"Users\u\Documents\Vendor\c.txt"), 13, 0),
            fixture::disposition(ROOT, 4, &v(r"Users\u\Documents\Vendor\c.txt"), 13, 1),
            fixture::disposition(ROOT, 5, &v(r"Users\u\Documents\Vendor\d.txt"), 99, 1),
        ];
        let doc = reduce(config(), events.iter().map(Ev::raw), 0, exists);
        assert_eq!(doc.validate(), Ok(()));
        doc
    };
    // The failed RMDir of `Projects` (it still holds files) does not count.
    let doc = docs(&|t: &TraceTarget| t.path().ends_with("Projects"));
    assert_eq!(doc.cleared.len(), 1);
    assert_eq!(doc.cleared[0].target.path(), r"C:\Users\u\Documents\Vendor");
    assert_eq!(
        doc.cleared[0].removed, 2,
        "a.txt and c.txt; b.txt was taken back"
    );
    assert_eq!(doc.unresolved, 1, "class 99");
    // Nothing gone: no entry at all.
    let doc = docs(&|_: &TraceTarget| true);
    assert!(doc.cleared.is_empty());
}

/// Review S6: a v1 file event issued by another thread than the one that logged it is not
/// attributed to the logging process.
#[test]
fn a_file_event_issued_by_another_thread_is_unresolved() {
    let mut e = fixture::new_file(ROOT, &v(r"Users\u\x.txt"), false);
    let l = e.layout;
    e.payload = fixture::payload(
        l,
        8,
        &[
            ("IssuingThreadId", V::N(77)),
            ("FileName", V::S(&v(r"Users\u\x.txt"))),
        ],
    );
    let doc = run(&[e], 0);
    assert!(doc.created.is_empty());
    assert_eq!(doc.unresolved, 1);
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
            // A delete taken back (disposition FALSE) is no removal.
            {
                let mut e = fixture::delete(ROOT, 2, &v(r"Users\u\keep.txt"));
                let l = e.layout;
                e.payload = fixture::payload(
                    l,
                    8,
                    &[
                        ("FileKey", V::N(2)),
                        ("ExtraInformation", V::N(0)),
                        ("FilePath", V::S(&v(r"Users\u\keep.txt"))),
                    ],
                );
                e
            },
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
    use std::cell::Cell;

    let mut reducer = Reducer::new(config());
    for i in 0..MAX_REMOVALS + 1 {
        reducer.push(&fixture::delete(ROOT, i as u64, &v(&format!(r"leftovers\{i}"))).raw());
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
