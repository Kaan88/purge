//! Tests of `fingerprints.refresh` and `fingerprints.state` (package M4-PREHARVEST): the run over a
//! fixture machine and an in-memory store, the external scan of a stored record through the broker,
//! and the live store's refusals on this machine's temp folder (no elevation needed).
//!
//! What only an elevated or VM run proves: that the live store accepts a correct admin-only `fp`
//! (purge-exec's `storage::tests` prove the checks on relaxed-policy stores; the broker's tests
//! cannot create a strict one unelevated, and the broker has no `test-support`), and the refresh of
//! the real inventory (hand-back timings are an engine-level run).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use purge_engine::pipeline::{self, PipelineError, Settings};
use purge_model::{FileTime, Fingerprint, ProgramId, View};
use purge_rpc::BaselineBuild;
use purge_rpc::error::{ErrorData, ErrorObject};
use purge_rpc::methods::{ProgramRef, RefreshParams, RefreshResult};
use purge_source::fixture::Fixture;
use purge_source::types::RegData;
use serde_json::{Value, json};

use super::*;
use crate::baseline::BuildHandle;
use crate::flow_tests::{app_fixture, ask, broker_id, medium_id};
use crate::serve::Wiring;
use crate::testkit::{
    FakeBuild, FakeClock, FakeHost, FakeParent, HELLO, ME, ScriptedConsent, expected, test_limits,
};
use crate::uninstall::{Flow, Machine, RunRequest};

const BROKER_DIR: &str = r"C:\Program Files\Purge Test App";
const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const OTHER_SID: &str = "S-1-5-21-1-2-3-1002";

// ---------------------------------------------------------------------------------------------------
// The fixture machine and the in-memory store
// ---------------------------------------------------------------------------------------------------

/// The store in memory: fingerprints by file name, the index, names that fail the store's check.
#[derive(Default)]
struct MemStore {
    files: Mutex<BTreeMap<String, (Fingerprint, SystemTime)>>,
    index: Mutex<Option<Vec<u8>>>,
    /// Names whose object fails the store's check: not listed, not read, not replaced (as
    /// `DocDir` sets such an object aside and refuses it).
    refused: Mutex<BTreeSet<String>>,
    writes: AtomicUsize,
}

impl MemStore {
    fn refused(&self, name: &str) -> bool {
        self.refused.lock().unwrap().contains(name)
    }

    fn names(&self) -> BTreeSet<String> {
        self.files.lock().unwrap().keys().cloned().collect()
    }

    fn index(&self) -> Index {
        Index::parse(
            self.index.lock().unwrap().as_deref().unwrap_or_default(),
            usize::MAX,
        )
    }

    fn put(&self, program: &ProgramId, fp: Fingerprint) {
        self.files
            .lock()
            .unwrap()
            .insert(record_name(program), (fp, SystemTime::now()));
    }
}

fn integrity(name: &str) -> ErrorObject {
    ErrorObject::server(ErrorData::StoreIntegrity {
        message: format!("{name} failed its check and was set aside"),
    })
}

impl RecordStore for MemStore {
    fn fingerprints(&self) -> Result<Vec<(String, SystemTime)>, ErrorObject> {
        Ok(self
            .files
            .lock()
            .unwrap()
            .iter()
            .filter(|(name, _)| !self.refused(name))
            .map(|(name, (_, time))| (name.clone(), *time))
            .collect())
    }

    fn size(&self, name: &str) -> Result<Option<u64>, ErrorObject> {
        if self.refused(name) {
            return Err(integrity(name));
        }
        Ok(self
            .files
            .lock()
            .unwrap()
            .get(name)
            .map(|(fp, _)| serde_json::to_vec(fp).unwrap().len() as u64))
    }

    fn read_index(&self) -> Result<Option<Vec<u8>>, ErrorObject> {
        Ok(self.index.lock().unwrap().clone())
    }

    fn write_index(&self, bytes: &[u8]) -> Result<(), ErrorObject> {
        *self.index.lock().unwrap() = Some(bytes.to_vec());
        Ok(())
    }

    fn remove(&self, name: &str) -> Result<bool, ErrorObject> {
        if self.refused(name) {
            return Err(integrity(name));
        }
        Ok(self.files.lock().unwrap().remove(name).is_some())
    }
}

/// A fixture machine over a shared store: two machines (before and after a change) share one.
struct TestMachine {
    fixture: Fixture,
    store: Arc<MemStore>,
}

impl TestMachine {
    fn new(fixture: Fixture, store: &Arc<MemStore>) -> Arc<TestMachine> {
        Arc::new(TestMachine {
            fixture,
            store: store.clone(),
        })
    }
}

impl Machine for TestMachine {
    fn sources(&self) -> pipeline::Sources<'_> {
        pipeline::Sources::of(&self.fixture)
    }

    fn run_uninstall(&self, _: RunRequest<'_>) -> Result<pipeline::Uninstalled, PipelineError> {
        Err(PipelineError::Precondition(
            "no uninstaller runs in these tests".into(),
        ))
    }

    fn read_fingerprint(&self, program: &ProgramId) -> Result<Option<Fingerprint>, ErrorObject> {
        let name = record_name(program);
        if self.store.refused(&name) {
            return Err(integrity(&name));
        }
        Ok(self
            .store
            .files
            .lock()
            .unwrap()
            .get(&name)
            .map(|(fp, _)| fp.clone())
            .filter(|fp| fp.program_id() == program))
    }

    fn write_fingerprint(
        &self,
        program: &ProgramId,
        fingerprint: &Fingerprint,
    ) -> Result<(), ErrorObject> {
        let name = record_name(program);
        if self.store.refused(&name) {
            return Err(integrity(&name));
        }
        self.store.writes.fetch_add(1, Ordering::SeqCst);
        self.store.put(program, fingerprint.clone());
        Ok(())
    }

    fn records(&self) -> Option<Box<dyn RecordStore + '_>> {
        Some(Box::new(StoreRef(&self.store)))
    }
}

/// The shared store as the machine hands it out.
struct StoreRef<'a>(&'a MemStore);

impl RecordStore for StoreRef<'_> {
    fn fingerprints(&self) -> Result<Vec<(String, SystemTime)>, ErrorObject> {
        self.0.fingerprints()
    }
    fn size(&self, name: &str) -> Result<Option<u64>, ErrorObject> {
        self.0.size(name)
    }
    fn read_index(&self) -> Result<Option<Vec<u8>>, ErrorObject> {
        self.0.read_index()
    }
    fn write_index(&self, bytes: &[u8]) -> Result<(), ErrorObject> {
        self.0.write_index(bytes)
    }
    fn remove(&self, name: &str) -> Result<bool, ErrorObject> {
        self.0.remove(name)
    }
}

fn user_id() -> ProgramId {
    ProgramId::user(ME, View::K64, "Purge User App").unwrap()
}

fn other_user_id() -> ProgramId {
    ProgramId::user(OTHER_SID, View::K64, "Purge Other User App").unwrap()
}

/// The flow tests' machine (a broker-route and a medium-route app, both machine scope) with a
/// per-user app in the caller's hive and one in another user's loaded hive.
fn machine_fixture() -> Fixture {
    let mut fx = app_fixture();
    for (sid, key, name, dir) in [
        (
            ME,
            "Purge User App",
            "Purge User App",
            r"C:\Users\tester\AppData\Local\Purge User App",
        ),
        (
            OTHER_SID,
            "Purge Other User App",
            "Purge Other User App",
            r"C:\Users\other\AppData\Local\Purge Other User App",
        ),
    ] {
        let k = format!(r"HKU\{sid}\{UNINSTALL}\{key}");
        fx.set_value(&k, "DisplayName", RegData::from_sz(name));
        fx.set_value(&k, "InstallLocation", RegData::from_sz(dir));
        fx.set_value(
            &k,
            "UninstallString",
            RegData::from_sz(&format!(r#""{dir}\uninstall.exe""#)),
        );
        fx.add_file(&format!(r"{dir}\uninstall.exe"), 2048);
        fx.add_file(&format!(r"{dir}\app.exe"), 4096);
    }
    fx
}

/// The programs a refresh of [`machine_fixture`] records for [`ME`].
fn mine() -> BTreeSet<ProgramId> {
    [broker_id(), medium_id(), user_id()].into_iter().collect()
}

fn now() -> FileTime {
    crate::purge::system_now()
}

/// A run with the default limits, no cancel and progress noted in `seen`.
fn refresh_with(
    machine: &TestMachine,
    params: &RefreshParams,
    limits: Limits,
    when: FileTime,
    cancelled: &dyn Fn() -> bool,
    seen: &mut Vec<(ProgramRef, u64, u64)>,
) -> Result<RefreshResult, ErrorObject> {
    let settings = Settings::default();
    let mut progress = |p: &ProgramRef, done: u64, total: u64| {
        seen.push((p.clone(), done, total));
        true
    };
    run_refresh(
        machine,
        &StoreRef(&machine.store),
        params,
        Run {
            user_sid: ME,
            settings: &settings,
            limits,
            now: when,
            cancelled,
            progress: &mut progress,
        },
    )
}

fn refresh_all(machine: &TestMachine) -> RefreshResult {
    refresh_with(
        machine,
        &RefreshParams::default(),
        Limits::STORE,
        now(),
        &|| false,
        &mut Vec::new(),
    )
    .expect("refresh")
}

/// The index and the store agree: every indexed name is a stored file and the other way round,
/// every entry names the program whose file it is, and every stored file holds that program's
/// whole fingerprint.
fn assert_consistent(store: &MemStore) {
    let index = store.index();
    let names = store.names();
    let indexed: BTreeSet<String> = index.files.keys().cloned().collect();
    assert_eq!(indexed, names, "the index and the store disagree");
    for (name, entry) in &index.files {
        let program = entry.program_id.as_ref().expect("a known program");
        assert_eq!(&record_name(program), name);
        let files = store.files.lock().unwrap();
        let (fp, _) = files.get(name).unwrap();
        assert_eq!(fp.program_id(), program);
        assert_eq!(
            entry.bytes,
            Some(serde_json::to_vec(fp).unwrap().len() as u64)
        );
    }
}

// ---------------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------------

#[test]
fn an_unchanged_inventory_records_nothing_the_second_time() {
    let store = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &store);
    let first = refresh_all(&machine);
    assert_eq!(first.recorded, 3, "{first:?}");
    assert_eq!(first.unchanged, 0);
    assert!(first.failed.is_empty(), "{:?}", first.failed);
    assert!(!first.cancelled);
    assert_consistent(&store);
    let stored: BTreeSet<ProgramId> = store
        .index()
        .files
        .values()
        .filter_map(|e| e.program_id.clone())
        .collect();
    assert_eq!(stored, mine());
    // What prepare would read back is the record.
    let fp = machine.read_fingerprint(&broker_id()).unwrap().unwrap();
    assert_eq!(fp.app.display_name, "Purge Test App");
    assert!(!fp.roots.is_empty());

    let writes = store.writes.load(Ordering::SeqCst);
    let second = refresh_all(&machine);
    assert_eq!(second.recorded, 0, "{second:?}");
    assert_eq!(second.unchanged, 3);
    assert_eq!(
        store.writes.load(Ordering::SeqCst),
        writes,
        "nothing written"
    );
    assert_consistent(&store);

    // The state line.
    let state = run_state(&*machine, &StoreRef(&store), ME).unwrap();
    assert_eq!(state.programs, 3);
    assert_eq!(state.recorded, 3);
    assert!(state.last.is_some());
}

#[test]
fn a_changed_entry_is_recorded_again() {
    let store = Arc::new(MemStore::default());
    refresh_all(&TestMachine::new(machine_fixture(), &store));
    // A new version of the broker-route app; and a new unins000.dat for the medium one.
    let mut fx = machine_fixture();
    fx.set_value(
        &broker_id().key_path(),
        "DisplayVersion",
        RegData::from_sz("2.0"),
    );
    let medium_dir = r"C:\Users\tester\AppData\Local\Purge Medium App";
    fx.add_file(&format!(r"{medium_dir}\unins000.dat"), 777);
    let changed = TestMachine::new(fx, &store);
    let result = refresh_all(&changed);
    assert_eq!(result.recorded, 2, "{result:?}");
    assert_eq!(result.unchanged, 1);
    assert_consistent(&store);
    // A record whose file is gone (or set aside) is recorded again, whatever its gate says.
    store.files.lock().unwrap().remove(&record_name(&user_id()));
    let again = refresh_all(&changed);
    assert_eq!((again.recorded, again.unchanged), (1, 2), "{again:?}");
}

#[test]
fn a_damaged_index_makes_programs_changed_never_unchanged() {
    let store = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &store);
    refresh_all(&machine);
    for damaged in [
        b"not json".to_vec(),
        br#"{"schema":"purge.fpindex/9","records":[]}"#.to_vec(),
        Vec::new(),
    ] {
        *store.index.lock().unwrap() = Some(damaged);
        let result = refresh_all(&machine);
        assert_eq!(result.recorded, 3, "{result:?}");
        assert_consistent(&store);
    }
    // An entry that names another program than its file's, or carries a malformed gate, is not
    // taken.
    let mut doc: Value = serde_json::from_slice(&store.index().to_bytes()).unwrap();
    for record in doc["records"].as_array_mut().unwrap() {
        record["program_id"] = json!(other_user_id().to_string());
    }
    let parsed = Index::parse(&serde_json::to_vec(&doc).unwrap(), usize::MAX);
    assert!(parsed.files.values().all(|e| e.program_id.is_none()));
    let mut doc: Value = serde_json::from_slice(&store.index().to_bytes()).unwrap();
    for record in doc["records"].as_array_mut().unwrap() {
        record["gate"] = json!("../../not-a-hash");
        record["file"] = json!(format!("{}x", record["file"].as_str().unwrap()));
    }
    assert!(
        Index::parse(&serde_json::to_vec(&doc).unwrap(), usize::MAX)
            .files
            .is_empty(),
        "names that are not a fingerprint's are dropped"
    );
}

#[test]
fn a_program_in_another_users_hive_is_never_harvested_for_the_caller() {
    let store = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &store);
    // The inventory does list it (the hive is loaded): only the refresh leaves it out.
    let inventory = pipeline::inventory(machine.sources());
    assert!(inventory.doc.entry(&other_user_id()).is_some());

    let mut seen = Vec::new();
    let result = refresh_with(
        &machine,
        &RefreshParams::default(),
        Limits::STORE,
        now(),
        &|| false,
        &mut seen,
    )
    .unwrap();
    assert_eq!(result.recorded, 3);
    assert!(seen.iter().all(|(p, _, _)| p.program_id != other_user_id()));
    assert!(
        machine
            .read_fingerprint(&other_user_id())
            .unwrap()
            .is_none()
    );
    let state = run_state(&*machine, &StoreRef(&store), ME).unwrap();
    assert_eq!(state.programs, 3, "another user's program is not counted");

    // Named by id: refused as not listed, nothing of it read or written.
    let writes = store.writes.load(Ordering::SeqCst);
    let mut seen = Vec::new();
    let named = refresh_with(
        &machine,
        &RefreshParams {
            program_ids: purge_rpc::methods::NonEmpty::new(vec![other_user_id()]),
        },
        Limits::STORE,
        now(),
        &|| false,
        &mut seen,
    )
    .unwrap();
    assert_eq!(named.recorded, 0);
    assert_eq!(named.failed.len(), 1);
    assert_eq!(named.failed[0].program.program_id, other_user_id());
    assert!(seen.is_empty(), "no harvest started");
    assert_eq!(store.writes.load(Ordering::SeqCst), writes);

    // The ids only narrow: one of mine is recorded alone, an unknown one fails.
    store.files.lock().unwrap().clear();
    *store.index.lock().unwrap() = None;
    let unknown = ProgramId::machine(View::K64, "Not Installed").unwrap();
    let narrowed = refresh_with(
        &machine,
        &RefreshParams {
            program_ids: purge_rpc::methods::NonEmpty::new(vec![
                medium_id(),
                unknown.clone(),
                medium_id(),
            ]),
        },
        Limits::STORE,
        now(),
        &|| false,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(narrowed.recorded, 1, "{narrowed:?}");
    assert_eq!(narrowed.failed.len(), 1);
    assert_eq!(narrowed.failed[0].program.program_id, unknown);
    assert_eq!(
        store.names(),
        [record_name(&medium_id())].into_iter().collect()
    );
}

#[test]
fn a_cancel_between_programs_leaves_every_file_whole_and_the_index_consistent() {
    for after in [0usize, 1] {
        let store = Arc::new(MemStore::default());
        let machine = TestMachine::new(machine_fixture(), &store);
        let watched = store.clone();
        let cancel = move || watched.writes.load(Ordering::SeqCst) > after;
        let result = refresh_with(
            &machine,
            &RefreshParams::default(),
            Limits::STORE,
            now(),
            &cancel,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(result.cancelled, "after {after}: {result:?}");
        assert_eq!(result.recorded as usize, after + 1, "after {after}");
        assert_eq!(store.names().len(), after + 1);
        assert_consistent(&store);
        // The next run records the rest, and what was written stays unchanged.
        let rest = refresh_all(&machine);
        assert_eq!(
            rest.unchanged as usize,
            after + 1,
            "after {after}: {rest:?}"
        );
        assert_eq!(rest.recorded as usize, 3 - (after + 1));
        assert_consistent(&store);
    }
    // A cancel before the first program records nothing, and still writes an index.
    let store = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &store);
    let result = refresh_with(
        &machine,
        &RefreshParams::default(),
        Limits::STORE,
        now(),
        &|| true,
        &mut Vec::new(),
    )
    .unwrap();
    assert!(result.cancelled);
    assert_eq!(result.recorded, 0);
    assert!(store.names().is_empty());
    assert!(store.index.lock().unwrap().is_some());
}

#[test]
fn a_record_that_fails_the_store_check_is_not_read() {
    let store = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &store);
    // A planted document under the broker app's name, which the store's check refuses.
    let mut planted = machine.read_fingerprint(&broker_id()).unwrap();
    assert!(planted.is_none());
    refresh_all(&machine);
    planted = machine.read_fingerprint(&broker_id()).unwrap();
    let mut planted = planted.unwrap();
    planted.app.display_name = "planted".into();
    store.put(&broker_id(), planted);
    store
        .refused
        .lock()
        .unwrap()
        .insert(record_name(&broker_id()));

    // Not listed, so not current: the refresh tries to record it again, and the store refuses the
    // name (it is set aside, never replaced or read).
    let result = refresh_all(&machine);
    assert_eq!(result.unchanged, 2, "{result:?}");
    assert_eq!(result.failed.len(), 1, "{result:?}");
    assert_eq!(result.failed[0].program.program_id, broker_id());
    assert!(!store.index().files.contains_key(&record_name(&broker_id())));
    // Every read of it is refused: neither leftovers.stored nor the external scan sees the
    // planted document (through the broker below).
    assert!(machine.read_fingerprint(&broker_id()).is_err());
    let broker = Broker::start(machine.clone());
    let c = broker.client();
    let reply = ask(
        &c,
        2,
        "leftovers.scan",
        json!({ "program_id": broker_id() }),
    );
    assert_eq!(reply["error"]["data"]["kind"], "store_integrity", "{reply}");
    let state = ask(&c, 3, "fingerprints.state", json!({}));
    assert_eq!(state["result"]["recorded"], 2, "{state}");
}

#[test]
fn records_over_the_limits_are_not_written() {
    let store = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &store);
    let tiny = Limits {
        max_record_bytes: 16,
        ..Limits::STORE
    };
    let mut seen = Vec::new();
    let result = refresh_with(
        &machine,
        &RefreshParams::default(),
        tiny,
        now(),
        &|| false,
        &mut seen,
    )
    .unwrap();
    assert_eq!(result.recorded, 0);
    assert_eq!(result.failed.len(), 3);
    assert!(result.failed[0].reason.contains("more than"), "{result:?}");
    assert!(store.names().is_empty());

    // Two records at most: the third program is refused, and replacing one stays allowed.
    let two = Limits {
        max_records: 2,
        ..Limits::STORE
    };
    let result = refresh_with(
        &machine,
        &RefreshParams::default(),
        two,
        now(),
        &|| false,
        &mut seen,
    )
    .unwrap();
    assert_eq!(result.recorded, 2, "{result:?}");
    assert_eq!(result.failed.len(), 1);
    assert!(result.failed[0].reason.contains("full"), "{result:?}");
    let mut fx = machine_fixture();
    fx.set_value(
        &broker_id().key_path(),
        "DisplayVersion",
        RegData::from_sz("3.0"),
    );
    fx.set_value(
        &medium_id().key_path(),
        "DisplayVersion",
        RegData::from_sz("3.0"),
    );
    let changed = TestMachine::new(fx, &store);
    let replaced = refresh_with(
        &changed,
        &RefreshParams::default(),
        two,
        now(),
        &|| false,
        &mut seen,
    )
    .unwrap();
    assert_eq!(replaced.recorded, 2, "replacing is allowed: {replaced:?}");
    assert_eq!(replaced.failed.len(), 1, "the third is still refused");
    assert_consistent(&store);

    // A byte cap: the store holds what it holds, no new program passes it.
    let store = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &store);
    refresh_with(
        &machine,
        &RefreshParams {
            program_ids: purge_rpc::methods::NonEmpty::new(vec![broker_id()]),
        },
        Limits::STORE,
        now(),
        &|| false,
        &mut seen,
    )
    .unwrap();
    let held = store
        .index()
        .files
        .values()
        .filter_map(|e| e.bytes)
        .sum::<u64>();
    let capped = Limits {
        max_store_bytes: held + 1,
        ..Limits::STORE
    };
    let result = refresh_with(
        &machine,
        &RefreshParams::default(),
        capped,
        now(),
        &|| false,
        &mut seen,
    )
    .unwrap();
    assert_eq!((result.recorded, result.unchanged), (0, 1), "{result:?}");
    assert_eq!(result.failed.len(), 2);
}

#[test]
fn a_removed_program_is_pruned_after_ninety_days_and_kept_before() {
    let store = Arc::new(MemStore::default());
    let before = TestMachine::new(machine_fixture(), &store);
    refresh_all(&before);
    // The broker app is removed outside Purge.
    let mut fx = machine_fixture();
    fx.remove_key(&broker_id().key_path());
    let after = TestMachine::new(fx, &store);
    let t0 = now();
    let result = refresh_all(&after);
    assert_eq!((result.removed, result.unchanged), (0, 2), "{result:?}");
    let name = record_name(&broker_id());
    let entry = store.index().files.get(&name).cloned().expect("kept");
    let since = entry.absent_since.expect("absent noted");
    assert!(since.0 >= t0.0);
    // 89 days later it is still the proof an external scan needs.
    let day = 24 * 60 * 60 * 10_000_000u64;
    let at = |d: u64| FileTime(since.0 + d * day);
    let kept = refresh_with(
        &after,
        &RefreshParams::default(),
        Limits::STORE,
        at(89),
        &|| false,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(kept.removed, 0);
    assert!(store.names().contains(&name));
    assert_eq!(
        store.index().files[&name].absent_since,
        Some(since),
        "the absence keeps its start"
    );
    // After 90 days it goes.
    let pruned = refresh_with(
        &after,
        &RefreshParams::default(),
        Limits::STORE,
        at(91),
        &|| false,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(pruned.removed, 1, "{pruned:?}");
    assert!(!store.names().contains(&name));
    assert_consistent(&store);
    // A program that comes back is present again (a day later: the others were recorded again at
    // 89 days, their records being older than the age limit then).
    let back = refresh_with(
        &before,
        &RefreshParams::default(),
        Limits::STORE,
        at(92),
        &|| false,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!((back.recorded, back.unchanged), (1, 2), "{back:?}");
    assert!(
        store
            .index()
            .files
            .values()
            .all(|e| e.absent_since.is_none())
    );
}

#[test]
fn a_record_prepare_wrote_joins_the_index() {
    let store = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &store);
    refresh_all(&machine);
    // Unknown to the index (as a fingerprint of `uninstall.prepare` is): it joins with its size,
    // and with no gate it is recorded once more.
    *store.index.lock().unwrap() = None;
    let result = refresh_all(&machine);
    assert_eq!(result.recorded, 3, "{result:?}");
    assert_consistent(&store);
    // One of a program that is gone joins as absent, with no program known.
    let gone = ProgramId::machine(View::K64, "Gone Long Ago").unwrap();
    let mut fp = machine.read_fingerprint(&broker_id()).unwrap().unwrap();
    fp.app.program_id = gone.clone();
    store.put(&gone, fp);
    let result = refresh_all(&machine);
    assert_eq!(result.unchanged, 3);
    let entry = &store.index().files[&record_name(&gone)];
    assert!(entry.program_id.is_none());
    assert!(entry.absent_since.is_some());
    assert!(entry.bytes.is_some());
}

// ---------------------------------------------------------------------------------------------------
// Whose record, and what the gate sees (the M4-PREHARVEST review)
// ---------------------------------------------------------------------------------------------------

/// [`machine_fixture`] as the account `sid` sees it: the harvest's interactive user is `sid`.
fn fixture_as(sid: &str) -> Fixture {
    let mut fx = machine_fixture();
    fx.system_mut().user_sid = Some(sid.to_owned());
    fx
}

/// A run for the account `sid` at `when`, with the default limits and no cancel.
fn refresh_as(machine: &dyn Machine, sid: &str, when: FileTime) -> RefreshResult {
    let settings = Settings::default();
    let records = machine.records().expect("a store");
    run_refresh(
        machine,
        &*records,
        &RefreshParams::default(),
        Run {
            user_sid: sid,
            settings: &settings,
            limits: Limits::STORE,
            now: when,
            cancelled: &|| false,
            progress: &mut |_, _, _| true,
        },
    )
    .expect("refresh")
}

/// `n` days in `FILETIME` ticks.
const DAY: u64 = 24 * 60 * 60 * 10_000_000;

#[test]
fn another_accounts_refresh_records_the_program_again_for_itself() {
    let store = Arc::new(MemStore::default());
    refresh_all(&TestMachine::new(machine_fixture(), &store));
    let theirs = TestMachine::new(fixture_as(OTHER_SID), &store);
    // The machine-scope programs were recorded for ME: for OTHER they are not current.
    let result = refresh_as(&*theirs, OTHER_SID, now());
    assert_eq!(result.unchanged, 0, "{result:?}");
    for program in [broker_id(), medium_id()] {
        let fp = theirs.read_fingerprint(&program).unwrap().unwrap();
        assert!(fp.user_sid.eq_ignore_ascii_case(OTHER_SID), "{program}");
    }
    let again = refresh_as(&*theirs, OTHER_SID, now());
    assert_eq!(again.recorded, 0, "current for OTHER now: {again:?}");

    // A harvest that reads the machine as another account than the caller's writes nothing.
    let store = Arc::new(MemStore::default());
    let skewed = TestMachine::new(machine_fixture(), &store);
    let result = refresh_as(&*skewed, OTHER_SID, now());
    assert_eq!(result.recorded, 0, "{result:?}");
    assert!(
        result
            .failed
            .iter()
            .all(|f| f.reason.contains("another account")),
        "{result:?}"
    );
    assert!(store.names().is_empty());
}

#[test]
fn another_users_program_is_never_judged_absent_by_this_account() {
    let store = Arc::new(MemStore::default());
    refresh_all(&TestMachine::new(machine_fixture(), &store));
    let name = record_name(&user_id());
    // OTHER's run while ME's hive is loaded: ME's per-user program is present.
    refresh_as(
        &*TestMachine::new(fixture_as(OTHER_SID), &store),
        OTHER_SID,
        now(),
    );
    assert_eq!(store.index().files[&name].absent_since, None);
    // The same with an index that does not know the record's program (lost, or a record of
    // `prepare`): it is present by the whole inventory, and learns its program.
    *store.index.lock().unwrap() = None;
    refresh_as(
        &*TestMachine::new(fixture_as(OTHER_SID), &store),
        OTHER_SID,
        now(),
    );
    let entry = &store.index().files[&name];
    assert_eq!(entry.absent_since, None);
    assert_eq!(entry.program_id, Some(user_id()));
    // ME's hive is not loaded (ME logged off): OTHER's runs never start its absence, so it is not
    // pruned however long ME stays away.
    let mut fx = fixture_as(OTHER_SID);
    fx.remove_key(&user_id().key_path());
    let unloaded = TestMachine::new(fx, &store);
    refresh_as(&*unloaded, OTHER_SID, now());
    let later = refresh_as(&*unloaded, OTHER_SID, FileTime(now().0 + 91 * DAY));
    assert_eq!(later.removed, 0, "{later:?}");
    assert!(store.names().contains(&name));
    assert_eq!(store.index().files[&name].absent_since, None);
    // ME's own run with the program gone starts it.
    let mut fx = machine_fixture();
    fx.remove_key(&user_id().key_path());
    refresh_all(&TestMachine::new(fx, &store));
    assert!(store.index().files[&name].absent_since.is_some());
}

#[test]
fn a_record_older_than_thirty_days_is_made_again() {
    let store = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &store);
    let t0 = now();
    refresh_as(&*machine, ME, t0);
    let young = refresh_as(&*machine, ME, FileTime(t0.0 + 29 * DAY));
    assert_eq!((young.recorded, young.unchanged), (0, 3), "{young:?}");
    let old = refresh_as(&*machine, ME, FileTime(t0.0 + 31 * DAY));
    assert_eq!((old.recorded, old.unchanged), (3, 0), "{old:?}");
    // A record from the future (the clock was set back) is not current either.
    let back = refresh_as(&*machine, ME, t0);
    assert_eq!(back.recorded, 3, "{back:?}");
}

#[test]
fn a_change_inside_the_install_folder_or_of_the_keys_time_is_recorded_again() {
    let store = Arc::new(MemStore::default());
    refresh_all(&TestMachine::new(machine_fixture(), &store));
    // A self-updater moved files inside the same folder: only the folder's time changed.
    let mut fx = machine_fixture();
    fx.set_times(
        BROKER_DIR,
        purge_source::types::FileTimes {
            modified: Some(FileTime(134_100_000_000_000_000)),
            ..Default::default()
        },
    );
    let writes = store.writes.load(Ordering::SeqCst);
    let result = refresh_all(&TestMachine::new(fx, &store));
    assert_eq!((result.recorded, result.unchanged), (1, 2), "{result:?}");
    assert_eq!(store.writes.load(Ordering::SeqCst), writes + 1);
    // The Uninstall key was written again with the same values: only its time changed.
    let store = Arc::new(MemStore::default());
    refresh_all(&TestMachine::new(machine_fixture(), &store));
    let mut fx = machine_fixture();
    fx.set_key_lwt(&medium_id().key_path(), FileTime(134_100_000_000_000_000));
    let result = refresh_all(&TestMachine::new(fx, &store));
    assert_eq!((result.recorded, result.unchanged), (1, 2), "{result:?}");
}

#[test]
fn a_windows_folder_is_not_part_of_the_gate() {
    // A Windows Installer program: its uninstaller is `MsiExec.exe` in System32.
    let key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{11111111-2222-3333-4444-555555555555}";
    let mut fx = machine_fixture();
    fx.set_value(key, "DisplayName", RegData::from_sz("Msi App"));
    fx.set_value(
        key,
        "UninstallString",
        RegData::from_sz("MsiExec.exe /X{11111111-2222-3333-4444-555555555555}"),
    );
    fx.add_dir(r"C:\Windows\System32");
    let env: BTreeMap<String, String> = [
        ("SYSTEMROOT".to_owned(), r"C:\Windows".to_owned()),
        ("WINDIR".to_owned(), r"C:\Windows".to_owned()),
    ]
    .into_iter()
    .collect();
    let gate_of = |fx: &Fixture| {
        let inventory = pipeline::inventory(pipeline::Sources::of(fx));
        let entry = inventory
            .doc
            .entries
            .iter()
            .find(|e| e.display_name == "Msi App")
            .expect("listed")
            .clone();
        let commands = pipeline::uninstall_commands(&entry, &env);
        let exe = commands.command.expect("a command").exe;
        assert!(
            exe.to_ascii_lowercase()
                .starts_with(r"c:\windows\system32\"),
            "{exe}"
        );
        gate(pipeline::Sources::of(fx), &entry, &env, ME)
    };
    let before = gate_of(&fx);
    // Windows updated: System32's time changed, and a file named like Inno's log appeared there.
    fx.set_times(
        r"C:\Windows\System32",
        purge_source::types::FileTimes {
            modified: Some(FileTime(134_100_000_000_000_000)),
            ..Default::default()
        },
    );
    fx.add_file(r"C:\Windows\System32\unins000.dat", 10);
    assert_eq!(gate_of(&fx), before);
}

/// A [`TestMachine`] whose Uninstall key of one program vanishes once [`Vanishing::gone`] is set:
/// the program is uninstalled while the refresh runs.
struct Vanishing {
    inner: Arc<TestMachine>,
    key: String,
    gone: std::sync::atomic::AtomicBool,
    /// What a read of the hidden key answers.
    error: purge_source::types::SourceError,
}

impl Vanishing {
    fn hidden(&self, key: &str) -> bool {
        self.gone.load(Ordering::SeqCst) && key.eq_ignore_ascii_case(&self.key)
    }
}

impl purge_source::registry::RegistrySource for Vanishing {
    fn key_info(
        &self,
        key: &str,
    ) -> purge_source::types::SourceResult<purge_source::types::KeyInfo> {
        if self.hidden(key) {
            return Err(self.error.clone());
        }
        self.inner.fixture.key_info(key)
    }
    fn subkeys(&self, key: &str) -> purge_source::types::SourceResult<Vec<String>> {
        if self.hidden(key) {
            return Err(self.error.clone());
        }
        self.inner.fixture.subkeys(key)
    }
    fn values(
        &self,
        key: &str,
    ) -> purge_source::types::SourceResult<Vec<purge_source::types::RegValue>> {
        if self.hidden(key) {
            return Err(self.error.clone());
        }
        self.inner.fixture.values(key)
    }
    fn value(&self, key: &str, name: &str) -> purge_source::types::SourceResult<RegData> {
        if self.hidden(key) {
            return Err(self.error.clone());
        }
        self.inner.fixture.value(key, name)
    }
    fn loaded_user_sids(&self) -> purge_source::types::SourceResult<Vec<String>> {
        self.inner.fixture.loaded_user_sids()
    }
    fn current_control_set(&self) -> purge_source::types::SourceResult<u32> {
        self.inner.fixture.current_control_set()
    }
}

impl Machine for Vanishing {
    fn sources(&self) -> pipeline::Sources<'_> {
        pipeline::Sources {
            reg: self,
            fs: &self.inner.fixture,
            sys: &self.inner.fixture,
        }
    }
    fn run_uninstall(
        &self,
        request: RunRequest<'_>,
    ) -> Result<pipeline::Uninstalled, PipelineError> {
        self.inner.run_uninstall(request)
    }
    fn read_fingerprint(&self, program: &ProgramId) -> Result<Option<Fingerprint>, ErrorObject> {
        self.inner.read_fingerprint(program)
    }
    fn write_fingerprint(
        &self,
        program: &ProgramId,
        fingerprint: &Fingerprint,
    ) -> Result<(), ErrorObject> {
        self.inner.write_fingerprint(program, fingerprint)
    }
    fn records(&self) -> Option<Box<dyn RecordStore + '_>> {
        self.inner.records()
    }
}

#[test]
fn a_program_uninstalled_while_it_is_recorded_keeps_the_record_it_had() {
    let store = Arc::new(MemStore::default());
    let machine = Vanishing {
        inner: TestMachine::new(machine_fixture(), &store),
        key: broker_id().key_path(),
        gone: std::sync::atomic::AtomicBool::new(false),
        error: purge_source::types::SourceError::NotFound,
    };
    // Its harvest starts, then its uninstaller removes it.
    let settings = Settings::default();
    let records = machine.records().unwrap();
    let mut progress = |program: &ProgramRef, _: u64, _: u64| {
        if program.program_id == broker_id() {
            machine.gone.store(true, Ordering::SeqCst);
        }
        true
    };
    let result = run_refresh(
        &machine,
        &*records,
        &RefreshParams::default(),
        Run {
            user_sid: ME,
            settings: &settings,
            limits: Limits::STORE,
            now: now(),
            cancelled: &|| false,
            progress: &mut progress,
        },
    )
    .unwrap();
    assert_eq!(result.recorded, 2, "{result:?}");
    assert_eq!(result.failed.len(), 1, "{result:?}");
    assert_eq!(result.failed[0].program.program_id, broker_id());
    assert!(
        result.failed[0].reason.contains("changed while"),
        "{result:?}"
    );
    assert!(
        !store.names().contains(&record_name(&broker_id())),
        "no thin record"
    );
    assert_consistent(&store);
}

#[test]
fn the_runs_own_warnings_reach_the_client() {
    let store = Arc::new(MemStore::default());
    // The 32-bit Uninstall key cannot be read: the inventory, and so the run, warns.
    let machine = Vanishing {
        inner: TestMachine::new(machine_fixture(), &store),
        key: r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall".into(),
        gone: std::sync::atomic::AtomicBool::new(true),
        error: purge_source::types::SourceError::AccessDenied,
    };
    let sources = machine.sources();
    let inventory = pipeline::inventory(sources);
    let alone = pipeline::harvest_many(
        sources,
        &inventory,
        &[],
        purge_identity::kbdata::Kb::shipped(),
        &Settings::default(),
        &mut |_| std::ops::ControlFlow::Continue(()),
    );
    assert!(!alone.warnings.is_empty(), "the run warns");
    let result = refresh_as(&machine, ME, now());
    assert_eq!(result.recorded, 3, "{result:?}");
    let messages: Vec<&str> = result.warnings.iter().map(|w| w.message.as_str()).collect();
    assert_eq!(messages, alone.warnings, "{result:?}");
    assert!(result.warnings.iter().all(|w| w.code == REFRESH_WARNING));
}

// ---------------------------------------------------------------------------------------------------
// Through the broker
// ---------------------------------------------------------------------------------------------------

/// One broker over a [`TestMachine`] in a thread.
struct Broker {
    net: crate::testkit::MemNet,
}

impl Broker {
    fn start(machine: Arc<TestMachine>) -> Broker {
        Broker::start_as(machine, ME)
    }

    /// A broker whose checked client is the account `sid`.
    fn start_as(machine: Arc<TestMachine>, sid: &str) -> Broker {
        let net = crate::testkit::MemNet::default();
        let wiring = Wiring {
            link: net.link(),
            handler: Flow::new(machine),
            expected: purge_win::pipe::ExpectedPeer {
                user_sid: sid.to_owned(),
                ..expected()
            },
            parent: Arc::new(FakeParent::default()),
            consent: Arc::new(Arc::new(ScriptedConsent::default())),
            host: Arc::new(FakeHost),
            clock: Arc::new(FakeClock::default()),
            build: Some(FakeBuild::new(BaselineBuild::None {
                reason: "test".into(),
            }) as Arc<dyn BuildHandle>),
            settings: Settings::default(),
            limits: test_limits(),
        };
        std::thread::spawn(move || crate::serve::run(wiring));
        Broker { net }
    }

    fn client(&self) -> crate::testkit::Client {
        let c = self.net.connect(Ok(()));
        c.send_line(HELLO);
        assert_eq!(c.reply()["id"], 1);
        c
    }
}

/// Sends a request and collects its notifications until its response.
fn ask_noting(
    c: &crate::testkit::Client,
    id: u64,
    method: &str,
    params: Value,
) -> (Value, Vec<Value>) {
    c.send_line(&crate::testkit::request(id, method, &params));
    let mut notes = Vec::new();
    loop {
        let line = c
            .recv(crate::flow_tests::LONG)
            .unwrap_or_else(|| panic!("no answer to {method}"));
        if line.get("id").and_then(Value::as_u64) == Some(id) {
            return (line, notes);
        }
        notes.push(line);
    }
}

#[test]
fn refresh_and_state_through_the_broker() {
    let store = Arc::new(MemStore::default());
    let broker = Broker::start(TestMachine::new(machine_fixture(), &store));
    let c = broker.client();
    let state = ask(&c, 2, "fingerprints.state", json!({}));
    assert_eq!(state["result"]["programs"], 3, "{state}");
    assert_eq!(state["result"]["recorded"], 0);
    assert_eq!(state["result"]["last"], Value::Null);

    let (reply, notes) = ask_noting(&c, 3, "fingerprints.refresh", json!({}));
    assert_eq!(reply["result"]["recorded"], 3, "{reply}");
    assert_eq!(reply["result"]["cancelled"], false);
    let progress: Vec<&Value> = notes
        .iter()
        .filter(|n| n["method"] == "refresh.progress")
        .collect();
    assert_eq!(progress.len(), 3, "{notes:?}");
    assert_eq!(progress[0]["params"]["total"], 3);
    assert_eq!(progress[0]["params"]["request"], 3);
    assert!(
        progress[0]["params"]["phase"]
            .as_str()
            .unwrap()
            .starts_with("Recording 1 of 3: "),
        "{progress:?}"
    );
    let state = ask(&c, 4, "fingerprints.state", json!({}));
    assert_eq!(state["result"]["recorded"], 3, "{state}");
    assert!(state["result"]["last"].is_u64());
    let stored = ask(
        &c,
        5,
        "leftovers.stored",
        json!({ "program_ids": [broker_id(), medium_id(), user_id()] }),
    );
    assert_eq!(
        stored["result"]["stored"].as_array().unwrap().len(),
        3,
        "{stored}"
    );

    // Another account's program named by id is `gone` before anything runs.
    let reply = ask(
        &c,
        6,
        "fingerprints.refresh",
        json!({ "program_ids": [other_user_id()] }),
    );
    assert_eq!(reply["error"]["data"]["kind"], "gone", "{reply}");
    assert_eq!(reply["error"]["data"]["id"], "program", "{reply}");
}

#[test]
fn a_machine_without_a_store_refuses_both_methods() {
    let machine = Arc::new(crate::flow_tests::FixtureMachine::new(app_fixture()));
    let net = crate::testkit::MemNet::default();
    let wiring = Wiring {
        link: net.link(),
        handler: Flow::new(machine),
        expected: expected(),
        parent: Arc::new(FakeParent::default()),
        consent: Arc::new(Arc::new(ScriptedConsent::default())),
        host: Arc::new(FakeHost),
        clock: Arc::new(FakeClock::default()),
        build: None,
        settings: Settings::default(),
        limits: test_limits(),
    };
    std::thread::spawn(move || crate::serve::run(wiring));
    let c = net.connect(Ok(()));
    c.send_line(HELLO);
    c.reply();
    for (id, method) in [(2, "fingerprints.refresh"), (3, "fingerprints.state")] {
        let reply = ask(&c, id, method, json!({}));
        assert!(
            reply["error"]["data"]["message"]
                .as_str()
                .unwrap()
                .contains("no record store"),
            "{reply}"
        );
    }
}

/// The rows of a scan, all of them.
fn rows(c: &crate::testkit::Client, id: u64, scan_id: &Value) -> Vec<Value> {
    let page = ask(
        c,
        id,
        "scan.candidates",
        json!({ "scan_id": scan_id, "offset": 0, "limit": 500 }),
    );
    page["result"]["items"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

#[test]
fn an_external_scan_uses_the_stored_record() {
    let store = Arc::new(MemStore::default());
    // Before the record there is nothing to scan from.
    let mut fx = machine_fixture();
    fx.remove_key(&broker_id().key_path());
    for leaf in ["unins000.exe", "app.exe", "data.bin"] {
        fx.remove_path(&format!(r"{BROKER_DIR}\{leaf}"));
    }
    let removed = TestMachine::new(fx, &store);
    let broker = Broker::start(removed.clone());
    let c = broker.client();
    let reply = ask(
        &c,
        2,
        "leftovers.scan",
        json!({ "program_id": broker_id() }),
    );
    assert_eq!(reply["error"]["data"]["kind"], "gone", "{reply}");

    // Recorded while installed, removed outside Purge, then scanned from the record.
    refresh_all(&TestMachine::new(machine_fixture(), &store));
    let reply = ask(
        &c,
        3,
        "leftovers.scan",
        json!({ "program_id": broker_id() }),
    );
    let result = &reply["result"];
    assert_eq!(result["mode"], "external", "{reply}");
    assert_eq!(result["app_name"], "Purge Test App", "{reply}");
    let found = rows(&c, 4, &result["scan_id"]);
    assert!(!found.is_empty(), "the record gives candidates: {reply}");
    assert!(
        found.iter().any(|r| r["display_name"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("purge test app")),
        "{found:#?}"
    );
}

#[test]
fn an_external_scan_of_a_program_still_installed_is_forced() {
    let store = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &store);
    refresh_all(&machine);
    let broker = Broker::start(machine);
    let c = broker.client();
    let reply = ask(
        &c,
        2,
        "leftovers.scan",
        json!({ "program_id": broker_id() }),
    );
    let result = &reply["result"];
    assert_eq!(result["mode"], "external", "{reply}");
    assert_eq!(result["counts"]["safe"], 0, "{reply}");
    assert_eq!(result["counts"]["preselected"], 0, "{reply}");
    assert!(
        result["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["message"]
                .as_str()
                .unwrap_or_default()
                .contains("verify-gone failed")),
        "verify-gone ran afresh and failed: {reply}"
    );
    for row in rows(&c, 3, &result["scan_id"]) {
        assert_eq!(row["preselected"], false, "{row}");
        assert_ne!(row["band"], "Safe", "{row}");
    }
}

#[test]
fn a_stale_record_whose_root_now_belongs_to_another_program_gives_blocked_rows() {
    let store = Arc::new(MemStore::default());
    refresh_all(&TestMachine::new(machine_fixture(), &store));
    // The broker app went away outside Purge, and another program now lives in its folder.
    let mut fx = machine_fixture();
    fx.remove_key(&broker_id().key_path());
    let newcomer = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Newcomer";
    fx.set_value(newcomer, "DisplayName", RegData::from_sz("Newcomer"));
    fx.set_value(newcomer, "InstallLocation", RegData::from_sz(BROKER_DIR));
    fx.set_value(
        newcomer,
        "UninstallString",
        RegData::from_sz(&format!(r#""{BROKER_DIR}\newcomer-uninstall.exe""#)),
    );
    fx.add_file(&format!(r"{BROKER_DIR}\newcomer-uninstall.exe"), 1024);
    let broker = Broker::start(TestMachine::new(fx, &store));
    let c = broker.client();
    let reply = ask(
        &c,
        2,
        "leftovers.scan",
        json!({ "program_id": broker_id() }),
    );
    let result = &reply["result"];
    assert_eq!(result["mode"], "external", "{reply}");
    let found = rows(&c, 3, &result["scan_id"]);
    assert!(
        !found.is_empty(),
        "the stale record still gives rows: {reply}"
    );
    for row in &found {
        assert_eq!(row["band"], "Blocked", "{found:#?}");
        assert_eq!(row["preselected"], false, "{row}");
    }
    assert!(
        found.iter().any(|r| r["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|w| w["code"].as_str().unwrap_or_default().contains("OtherApp"))),
        "blocked because another program owns them: {found:#?}"
    );
    assert_eq!(result["counts"]["likely"], 0, "{reply}");
}

/// A record holds the recording account's hive and profile leftovers (M4-PREHARVEST review,
/// finding 1): another account is never given it, neither to scan nor as stored, while the account
/// it was made for still is.
#[test]
fn a_record_made_for_another_account_is_gone_to_this_one() {
    let store = Arc::new(MemStore::default());
    // ME records the broker app, which is then removed outside Purge.
    refresh_all(&TestMachine::new(machine_fixture(), &store));
    let mut fx = fixture_as(OTHER_SID);
    fx.remove_key(&broker_id().key_path());
    let removed = TestMachine::new(fx, &store);
    let broker = Broker::start_as(removed.clone(), OTHER_SID);
    let c = broker.client();
    let stored = ask(
        &c,
        2,
        "leftovers.stored",
        json!({ "program_ids": [broker_id(), medium_id()] }),
    );
    assert_eq!(stored["result"]["stored"], json!([]), "{stored}");
    let reply = ask(
        &c,
        3,
        "leftovers.scan",
        json!({ "program_id": broker_id() }),
    );
    assert_eq!(reply["error"]["data"]["kind"], "gone", "{reply}");
    assert_eq!(reply["error"]["data"]["id"], "program", "{reply}");

    // ME still is given it.
    let mine = Broker::start_as(removed, ME);
    let c = mine.client();
    let stored = ask(
        &c,
        2,
        "leftovers.stored",
        json!({ "program_ids": [broker_id()] }),
    );
    assert_eq!(
        stored["result"]["stored"].as_array().unwrap().len(),
        1,
        "{stored}"
    );
    let reply = ask(
        &c,
        3,
        "leftovers.scan",
        json!({ "program_id": broker_id() }),
    );
    assert_eq!(reply["result"]["mode"], "external", "{reply}");

    // A record with no account at all is given to nobody.
    let mut fp = removed_record(&store);
    fp.user_sid.clear();
    store.put(&broker_id(), fp.clone());
    assert!(!is_record_of(&fp, ME));
    let reply = ask(
        &c,
        4,
        "leftovers.scan",
        json!({ "program_id": broker_id() }),
    );
    assert_eq!(reply["error"]["data"]["kind"], "gone", "{reply}");
}

/// The broker app's record in `store`.
fn removed_record(store: &MemStore) -> Fingerprint {
    store.files.lock().unwrap()[&record_name(&broker_id())]
        .0
        .clone()
}

// ---------------------------------------------------------------------------------------------------
// The live store, refused on this machine's temp folder
// ---------------------------------------------------------------------------------------------------

/// A fresh folder under the temp directory, made by this (unelevated or elevated) process with the
/// ACL it inherits: the creator may write it, so it is never an admin-only store.
fn temp_root(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "purge-refresh-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Every file under `dir`, with its bytes.
fn tree(dir: &std::path::Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    let (out, denied) = tree_readable(dir);
    assert!(denied.is_empty(), "unreadable: {denied:?}");
    out
}

/// Every file under `dir` this process can read, with its bytes, and the directories it may not
/// list. A store directory the check set aside gets the admin-only descriptor, so an unelevated
/// test process cannot list it (an elevated one can).
fn tree_readable(
    dir: &std::path::Path,
) -> (
    BTreeMap<std::path::PathBuf, Vec<u8>>,
    Vec<std::path::PathBuf>,
) {
    let mut out = BTreeMap::new();
    let mut denied = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(here) = stack.pop() {
        let listing = match std::fs::read_dir(&here) {
            Ok(listing) => listing,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                denied.push(here);
                continue;
            }
            Err(e) => panic!("{}: {e}", here.display()),
        };
        for item in listing {
            let item = item.unwrap();
            let kind = item.file_type().unwrap();
            if kind.is_dir() {
                stack.push(item.path());
            } else {
                out.insert(item.path(), std::fs::read(item.path()).unwrap());
            }
        }
    }
    (out, denied)
}

/// Runs a refresh over the live store at `data_root` with a machine that counts its harvests'
/// writes; the store must refuse before anything is harvested.
fn refused_live(data_root: &std::path::Path) -> (Result<RefreshResult, ErrorObject>, usize) {
    let live = LiveRecords::new(StorageRoots::new(data_root).unwrap());
    let mem = Arc::new(MemStore::default());
    let machine = TestMachine::new(machine_fixture(), &mem);
    let settings = Settings::default();
    let mut started = 0usize;
    let mut progress = |_: &ProgramRef, _: u64, _: u64| {
        started += 1;
        true
    };
    let result = run_refresh(
        &*machine,
        &live,
        &RefreshParams::default(),
        Run {
            user_sid: ME,
            settings: &settings,
            limits: Limits::STORE,
            now: now(),
            cancelled: &|| false,
            progress: &mut progress,
        },
    );
    assert!(
        run_state(&*machine, &live, ME).is_err(),
        "state refused too"
    );
    (result, started + mem.writes.load(Ordering::SeqCst))
}

#[test]
fn a_store_that_is_not_admin_only_is_refused_before_anything_is_read() {
    let root = temp_root("acl");
    let data_root = root.join("Purge");
    std::fs::create_dir_all(data_root.join("fp")).unwrap();
    let planted = data_root.join("fp").join(record_name(&broker_id()));
    std::fs::write(&planted, b"{\"planted\":true}").unwrap();
    std::fs::write(data_root.join("fp").join(INDEX_NAME), b"{}").unwrap();
    let (result, work) = refused_live(&data_root);
    let error = result.expect_err("a user-writable store is refused");
    assert!(
        matches!(error.data, Some(ErrorData::StoreIntegrity { .. })),
        "{error:?}"
    );
    assert_eq!(work, 0, "nothing harvested or written");
    // The planted file was neither read into a record nor replaced: whatever the check did with
    // the failing directory (set it aside), the bytes are the planted ones. Unelevated, the
    // directory set aside (the data root, renamed to `Purge.rejected-<time>` beside it) has the
    // admin-only descriptor and cannot be listed: then nothing else is unreadable, and the planted
    // file is no longer at its old path.
    let (files, denied) = tree_readable(&root);
    let planted_seen = files.values().any(|b| b == b"{\"planted\":true}");
    let set_aside_unreadable = !denied.is_empty()
        && denied.iter().all(|d| {
            d.parent() == Some(root.as_path())
                && d.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("Purge.rejected-"))
        })
        && !planted.exists();
    assert!(
        planted_seen || set_aside_unreadable,
        "{files:?}, unreadable {denied:?}"
    );
    assert!(
        files
            .values()
            .all(|b| !b.starts_with(b"{\"schema\":\"purge.fpindex"))
    );
    // Exactly one folder was moved aside (the refused refresh and the refused state read together
    // set aside one store, not two), and no new store appeared in the old one's place.
    let moved_aside: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("Purge.rejected-"))
        .collect();
    assert_eq!(
        moved_aside.len(),
        1,
        "exactly one folder moved aside: {moved_aside:?}"
    );
    assert!(
        !data_root.exists(),
        "no new store appeared in the place of the refused one"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_reparse_point_at_the_store_is_refused_and_not_followed() {
    let root = temp_root("junction");
    let target = root.join("elsewhere");
    std::fs::create_dir_all(target.join("fp")).unwrap();
    std::fs::write(
        target.join("fp").join(record_name(&broker_id())),
        b"planted",
    )
    .unwrap();
    let link = root.join("Purge");
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let before = tree(&target);
    let (result, work) = refused_live(&link);
    let error = result.expect_err("a junction at the data root is refused");
    assert!(
        matches!(error.data, Some(ErrorData::StoreIntegrity { .. })),
        "{error:?}"
    );
    assert_eq!(work, 0);
    assert_eq!(tree(&target), before, "nothing behind the junction changed");
    // `fp` itself a junction under a real (user-writable) data root: refused as well.
    let root2 = temp_root("fpjunction");
    let data_root = root2.join("Purge");
    std::fs::create_dir_all(&data_root).unwrap();
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(data_root.join("fp"))
        .arg(target.join("fp"))
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let (result, work) = refused_live(&data_root);
    assert!(result.is_err());
    assert_eq!(work, 0);
    assert_eq!(tree(&target), before, "nothing behind the junction changed");
    let _ = std::process::Command::new("cmd")
        .args(["/C", "rmdir"])
        .arg(&link)
        .output();
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&root2);
}

// ---------------------------------------------------------------------------------------------------
// The code itself
// ---------------------------------------------------------------------------------------------------

/// The refresh reaches the store only through [`RecordStore`] and the machine: it opens no path,
/// reads no file the user can write (no `%LOCALAPPDATA%`, nothing of the medium engine) and never
/// takes a path from the request (I10).
#[test]
fn the_refresh_reads_nothing_but_the_checked_store_and_the_machine() {
    let source = include_str!("refresh.rs");
    let code = &source[..source.find("#[cfg(test)]").unwrap()];
    for forbidden in [
        "std::fs",
        "File::open",
        "read_to_string",
        "LOCALAPPDATA",
        "fp_path",
        "data_root()",
        "purge_client",
    ] {
        assert!(!code.contains(forbidden), "refresh.rs uses {forbidden}");
    }
}

#[test]
fn record_names_match_the_uis_vector() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/purge-client/fixtures/fingerprint-names.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for n in v["names"].as_array().unwrap() {
        let program: ProgramId = n["program_id"].as_str().unwrap().parse().unwrap();
        assert_eq!(record_name(&program), n["file"].as_str().unwrap());
    }
}

#[test]
fn only_index_temporaries_of_the_exact_pattern_are_swept() {
    assert!(is_index_temp("index.json.4242.tmp"));
    for name in [
        "index.json",
        "index.json.tmp",
        "index.json.x.tmp",
        "index.json.-1.tmp",
        "fp-aa.json.1.tmp",
        "index.json.123456789012345678901.tmp",
    ] {
        assert!(!is_index_temp(name), "{name}");
    }
}

#[test]
fn the_index_round_trips() {
    let a = ProgramId::machine(View::K64, "A").unwrap();
    let mut index = Index::default();
    index.files.insert(
        record_name(&a),
        IndexEntry {
            program_id: Some(a.clone()),
            gate: Some("ab".repeat(32)),
            bytes: Some(42),
            recorded: Some(FileTime(7)),
            absent_since: Some(FileTime(9)),
        },
    );
    index
        .files
        .insert(format!("fp-{}.json", "c".repeat(64)), IndexEntry::default());
    assert_eq!(Index::parse(&index.to_bytes(), usize::MAX), index);
    assert_eq!(Index::parse(&index.to_bytes(), 1).files.len(), 1, "capped");
}
