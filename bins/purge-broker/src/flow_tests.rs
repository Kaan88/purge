//! Library tests of the request flow (`uninstall.*`, `leftovers.*`, `plan.create`) over the in-memory
//! transport and a fixture machine (package M3-BROKER-FLOW).
//!
//! The fixture is a small machine with one broker-route app (under `Program Files`), one medium-route
//! app (under the user's `AppData`) and leftover data. The scripted uninstaller never starts a process:
//! everything that needs an elevated broker or a VM is listed in the package notes, not faked here.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use purge_engine::pipeline::{self, Settings};
use purge_inventory::runner::{RanAs, Routing, RunReport, WaitEnd};
use purge_inventory::verify_gone::{MsiCheck, VerifyGoneCheck};
use purge_model::exec::op::resolve;
use purge_model::{
    Action, Band, Candidate, CandidateId, FileTime, Fingerprint, ProgramId, RunDoc, RunOutcome,
    RunSchema, ScanMode, TraceReason, TraceRoute, TraceState, VerifyGone, View,
};
use purge_rpc::BaselineBuild;
use purge_rpc::error::{ErrorData, ErrorObject, Refusal};
use purge_rpc::methods::{CandidateRef, ItemKind, PipeCall, PlanId, UninstallSessionId};
use purge_source::fixture::Fixture;
use purge_source::types::{ExistsState, RegData};
use purge_win::taskdialog::{Outcome as Answer, Page};
use serde_json::{Value, json};

use crate::baseline::BuildHandle;
use crate::lifetime::{Exit, ExitReason};
use crate::serve::{Ctx, Handler, Wiring};
use crate::testkit::{
    FakeBuild, FakeClock, FakeHost, FakeParent, HELLO, ME, ReplayFault, ReplayTracer, SECS,
    ScriptedConsent, expected, kind, request, test_limits,
};
use crate::uninstall::{Flow, Machine, RunRequest};

// ---------------------------------------------------------------------------------------------------
// The fixture machine
// ---------------------------------------------------------------------------------------------------

pub(crate) const UNINSTALL: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const BROKER_KEY: &str = "Purge Test App_is1";
pub(crate) const BROKER_NAME: &str = "Purge Test App";
pub(crate) const BROKER_DIR: &str = r"C:\Program Files\Purge Test App";
const MEDIUM_KEY: &str = "Purge Medium App_is1";
const MEDIUM_NAME: &str = "Purge Medium App";
pub(crate) const MEDIUM_DIR: &str = r"C:\Users\tester\AppData\Local\Purge Medium App";
const DATA_DIR: &str = r"C:\Users\tester\AppData\Local\Purge Test App";

/// A machine with the two apps and the broker app's leftover data.
pub(crate) fn app_fixture() -> Fixture {
    let mut fx = Fixture::builder()
        .os("Professional", 26340, 9882)
        .user_sid(ME)
        .elevated(true)
        .admin_only_roots(&[
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\Windows",
        ])
        .build();
    {
        let facts = fx.system_mut();
        for (name, value) in [
            ("USERNAME", "tester"),
            ("SYSTEMDRIVE", "C:"),
            ("WINDIR", r"C:\Windows"),
            ("SYSTEMROOT", r"C:\Windows"),
            ("PROGRAMFILES", r"C:\Program Files"),
            ("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
            ("PROGRAMDATA", r"C:\ProgramData"),
            ("PUBLIC", r"C:\Users\Public"),
            ("APPDATA", r"C:\Users\tester\AppData\Roaming"),
            ("LOCALAPPDATA", r"C:\Users\tester\AppData\Local"),
        ] {
            facts.env.entry(name.to_owned()).or_insert(value.to_owned());
        }
        if facts.profiles.as_ref().is_none_or(Vec::is_empty) {
            facts.profiles = Some(vec![purge_source::types::ProfileInfo {
                sid: ME.to_owned(),
                path: r"C:\Users\tester".to_owned(),
            }]);
        }
    }

    let broker = format!(r"{UNINSTALL}\{BROKER_KEY}");
    fx.set_value(&broker, "DisplayName", RegData::from_sz(BROKER_NAME));
    fx.set_value(&broker, "Publisher", RegData::from_sz("Purge Tests"));
    fx.set_value(&broker, "InstallLocation", RegData::from_sz(BROKER_DIR));
    fx.set_value(
        &broker,
        "DisplayIcon",
        RegData::from_sz(&format!(r"{BROKER_DIR}\app.exe")),
    );
    fx.set_value(
        &broker,
        "UninstallString",
        RegData::from_sz(&format!(r#""{BROKER_DIR}\unins000.exe""#)),
    );
    fx.set_value(
        &broker,
        "QuietUninstallString",
        RegData::from_sz(&format!(r#""{BROKER_DIR}\unins000.exe" /S"#)),
    );
    for (name, size) in [
        ("unins000.exe", 4096u64),
        ("app.exe", 8192),
        ("data.bin", 1024),
    ] {
        fx.add_file(&format!(r"{BROKER_DIR}\{name}"), size);
    }
    fx.add_file(&format!(r"{DATA_DIR}\cache.dat"), 2048);
    fx.set_value(
        &format!(r"HKU\{ME}\Software\PurgeTest"),
        "Cache",
        RegData::from_sz(DATA_DIR),
    );

    let medium = format!(r"{UNINSTALL}\{MEDIUM_KEY}");
    fx.set_value(&medium, "DisplayName", RegData::from_sz(MEDIUM_NAME));
    fx.set_value(&medium, "InstallLocation", RegData::from_sz(MEDIUM_DIR));
    fx.set_value(
        &medium,
        "UninstallString",
        RegData::from_sz(&format!(r#""{MEDIUM_DIR}\unins000.exe""#)),
    );
    fx.add_file(&format!(r"{MEDIUM_DIR}\unins000.exe"), 4096);
    fx.add_file(&format!(r"{MEDIUM_DIR}\app.exe"), 8192);
    fx
}

pub(crate) fn broker_id() -> ProgramId {
    ProgramId::machine(View::K64, BROKER_KEY).expect("program id")
}

pub(crate) fn medium_id() -> ProgramId {
    ProgramId::machine(View::K64, MEDIUM_KEY).expect("program id")
}

/// What the scripted uninstaller reports.
#[derive(Clone, Copy)]
pub(crate) struct ScriptedRun {
    pub(crate) outcome: RunOutcome,
    pub(crate) exit_code: Option<u32>,
    pub(crate) verify: VerifyGone,
    pub(crate) wait_for_stop_grace: bool,
    pub(crate) panic_in_grace: bool,
    pub(crate) pending_reboot: bool,
}

impl Default for ScriptedRun {
    fn default() -> Self {
        ScriptedRun {
            outcome: RunOutcome::Success,
            exit_code: Some(0),
            verify: VerifyGone::new(true, true, true),
            wait_for_stop_grace: false,
            panic_in_grace: false,
            pending_reboot: false,
        }
    }
}

/// The fixture machine: the engine's sources, a scripted uninstaller and an in-memory fingerprint store.
pub(crate) struct FixtureMachine {
    fixture: Fixture,
    runs: Mutex<Vec<String>>,
    scripted: Mutex<ScriptedRun>,
    verify: Mutex<Option<VerifyGone>>,
    stored: Mutex<BTreeMap<String, Fingerprint>>,
    unstorable: Mutex<Vec<Refusal>>,
    cap: Mutex<Option<ErrorObject>>,
}

impl FixtureMachine {
    pub(crate) fn new(fixture: Fixture) -> Self {
        FixtureMachine {
            fixture,
            runs: Mutex::new(Vec::new()),
            scripted: Mutex::new(ScriptedRun::default()),
            verify: Mutex::new(None),
            stored: Mutex::new(BTreeMap::new()),
            unstorable: Mutex::new(Vec::new()),
            cap: Mutex::new(None),
        }
    }

    pub(crate) fn script(&self, script: ScriptedRun) {
        *self.scripted.lock().unwrap() = script;
    }

    pub(crate) fn scripted_verify(&self, verify: VerifyGone) {
        *self.verify.lock().unwrap() = Some(verify);
    }

    pub(crate) fn runs(&self) -> Vec<String> {
        self.runs.lock().unwrap().clone()
    }

    pub(crate) fn stored(&self, program: &ProgramId) -> Option<Fingerprint> {
        self.stored
            .lock()
            .unwrap()
            .get(&program.to_string())
            .cloned()
    }

    /// The program ids with a stored fingerprint, sorted.
    pub(crate) fn stored_ids(&self) -> Vec<String> {
        self.stored.lock().unwrap().keys().cloned().collect()
    }

    pub(crate) fn refuse_unstorable(&self, refusals: Vec<Refusal>) {
        *self.unstorable.lock().unwrap() = refusals;
    }

    fn cap(&self, error: ErrorObject) {
        *self.cap.lock().unwrap() = Some(error);
    }
}

impl Machine for FixtureMachine {
    fn sources(&self) -> pipeline::Sources<'_> {
        pipeline::Sources::of(&self.fixture)
    }

    fn run_uninstall(
        &self,
        mut request: RunRequest<'_>,
    ) -> Result<pipeline::Uninstalled, pipeline::PipelineError> {
        if let Some(watch) = &mut request.watch {
            watch.start();
            watch.root((700, FileTime(11)));
        }
        self.runs
            .lock()
            .unwrap()
            .push(request.command.to_command_line());
        (request.progress)("uninstall: scripted");
        let script = *self.scripted.lock().unwrap();
        if script.wait_for_stop_grace {
            if let Some(grace) = request.grace {
                grace.enter_grace();
            }
            if let Some(cb) = request.on_wait_line.as_deref_mut() {
                cb(
                    "The uninstaller has finished. Waiting up to 3 minutes for Windows to remove \
                     Purge Test App from the installed programs list.",
                    Some(180),
                );
            }
            if script.panic_in_grace {
                panic!("simulated panic while in grace");
            }
            let deadline = std::time::Instant::now() + SECS;
            while std::time::Instant::now() < deadline {
                if request.grace.is_some_and(|g| g.should_stop()) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            if let Some(grace) = request.grace {
                grace.leave_grace();
            }
            if let Some(cb) = request.on_wait_line.as_deref_mut() {
                cb(
                    if script.pending_reboot {
                        "The uninstaller finishes after a restart. Purge checks what is left anyway."
                    } else {
                        "Stopped waiting after 1 s; Purge checks what is left anyway."
                    },
                    Some(0),
                );
            }
        }
        if let Some(watch) = &mut request.watch {
            watch.end(if script.outcome == RunOutcome::TimedOut {
                WaitEnd::TimedOut
            } else {
                WaitEnd::Settled
            });
        }
        let at = FileTime::from_unix_secs(1_800_000_000);
        request.fingerprint.window.t_start = Some(at);
        request.fingerprint.window.t_end = Some(at);
        request.fingerprint.verify_gone = Some(script.verify);
        let mut fingerprint = request.fingerprint.clone();
        fingerprint.co_removed.clear();
        let report = RunReport {
            doc: RunDoc {
                schema: RunSchema,
                program_id: request.program.clone(),
                cmd: request.command.to_command_line(),
                signer: None,
                t_start: at,
                t_end: at,
                exit_code: script.exit_code,
                outcome: script.outcome,
                verify_gone: script.verify,
                processes: Vec::new(),
                co_removed: Vec::new(),
            },
            command: request.command.clone(),
            routing: Routing {
                ran_as: RanAs::Elevated,
                should_run_medium: false,
            },
            wait_end: if script.wait_for_stop_grace {
                WaitEnd::ArpStayed
            } else {
                WaitEnd::Settled
            },
            verify: VerifyGoneCheck {
                arp: if script.verify.arp_gone {
                    ExistsState::Absent
                } else {
                    ExistsState::Present
                },
                msi: MsiCheck::NoProductCode,
                exes: Vec::new(),
                result: script.verify,
            },
            pending_reboot: script.pending_reboot,
            warnings: Vec::new(),
        };
        Ok(pipeline::Uninstalled {
            report,
            warnings: Vec::new(),
        })
    }

    fn verify_gone(&self, program: &ProgramId, fingerprint: &Fingerprint) -> VerifyGone {
        if let Some(verify) = *self.verify.lock().unwrap() {
            return verify;
        }
        let main_exes: Vec<String> = fingerprint
            .main_exes()
            .map(|exe| exe.path.clone())
            .collect();
        let sources = self.sources();
        purge_inventory::verify_gone::verify_gone(
            sources.reg,
            sources.fs,
            sources.sys,
            &purge_inventory::verify_gone::VerifyTarget {
                arp_key: program.key_path(),
                product_code: None,
                main_exes,
            },
        )
    }

    fn read_fingerprint(&self, program: &ProgramId) -> Result<Option<Fingerprint>, ErrorObject> {
        Ok(self.stored(program))
    }

    fn write_fingerprint(
        &self,
        program: &ProgramId,
        fingerprint: &Fingerprint,
    ) -> Result<(), ErrorObject> {
        self.stored
            .lock()
            .unwrap()
            .insert(program.to_string(), fingerprint.clone());
        Ok(())
    }

    fn unstorable(&self, _: &[&Candidate]) -> Result<Vec<Refusal>, ErrorObject> {
        if let Some(error) = self.cap.lock().unwrap().clone() {
            return Err(error);
        }
        Ok(self.unstorable.lock().unwrap().clone())
    }
}

// ---------------------------------------------------------------------------------------------------
// The handler and the harness
// ---------------------------------------------------------------------------------------------------

/// The flow, with the plans and scans it created kept for the test.
struct RecordingFlow {
    inner: Flow,
    plans: Arc<Mutex<Vec<Arc<crate::plan::Plan>>>>,
    scans: Arc<Mutex<Vec<Arc<crate::session::ScanSlot<crate::scan::Scan>>>>>,
}

impl Handler for RecordingFlow {
    type Session = crate::uninstall::Session;
    type Scan = crate::scan::Scan;
    type Plan = crate::plan::Plan;

    fn call(&self, ctx: &Ctx<'_, Self>, call: PipeCall) -> Result<Value, ErrorObject> {
        match call {
            PipeCall::PlanExecute(params) => {
                // The stand-in for M3-EXEC: take the plan (a plan id works once) and give the scan its
                // next plan.
                if let Ok(plan) = ctx.tables().plans.take(params.plan_id) {
                    plan.release(ctx.tables(), params.plan_id);
                }
                Err(ErrorObject::runtime("plan.execute is M3-EXEC"))
            }
            PipeCall::PlanCreate(params) => {
                let out = self.inner.dispatch(ctx, PipeCall::PlanCreate(params))?;
                let id: PlanId = out["plan_id"].as_str().unwrap_or_default().parse().unwrap();
                if let Ok(plan) = ctx.tables().plans.get(id) {
                    self.plans.lock().unwrap().push(plan);
                }
                Ok(out)
            }
            PipeCall::LeftoversScan(params) => {
                let out = self.inner.dispatch(ctx, PipeCall::LeftoversScan(params))?;
                let id = out["scan_id"].as_str().unwrap_or_default().parse().unwrap();
                if let Ok(scan) = ctx.tables().scans.get(id) {
                    self.scans.lock().unwrap().push(scan);
                }
                Ok(out)
            }
            other => self.inner.dispatch(ctx, other),
        }
    }
}

/// The engine settings of the real broker: the shipped baselines, unread directory rules (a fixture
/// knows nothing of the volume the files are on).
pub(crate) fn shipped_settings() -> Settings {
    Settings {
        baseline_dir: Some(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../kb/baselines")
                .to_path_buf(),
        ),
        ..Settings::default()
    }
}

/// One broker in a thread over the in-memory transport.
pub(crate) struct Broker {
    net: crate::testkit::MemNet,
    build: Arc<FakeBuild>,
    pub(crate) consent: Arc<ScriptedConsent>,
    parent: Arc<FakeParent>,
    pub(crate) machine: Arc<FixtureMachine>,
    plans: Arc<Mutex<Vec<Arc<crate::plan::Plan>>>>,
    pub(crate) scans: Arc<Mutex<Vec<Arc<crate::session::ScanSlot<crate::scan::Scan>>>>>,
    join: Option<JoinHandle<Exit>>,
}

impl Broker {
    pub(crate) fn start(machine: FixtureMachine) -> Broker {
        Broker::start_all(
            machine,
            BaselineBuild::None {
                reason: "test".into(),
            },
            Settings::default(),
        )
    }

    fn start_with(machine: FixtureMachine, build_state: BaselineBuild) -> Broker {
        Broker::start_all(machine, build_state, Settings::default())
    }

    pub(crate) fn start_with_settings(machine: FixtureMachine, settings: Settings) -> Broker {
        Broker::start_all(
            machine,
            BaselineBuild::None {
                reason: "test".into(),
            },
            settings,
        )
    }

    fn start_all(
        machine: FixtureMachine,
        build_state: BaselineBuild,
        settings: Settings,
    ) -> Broker {
        Self::start_with_tracer(machine, build_state, settings, None)
    }

    fn start_watched(machine: FixtureMachine, tracer: ReplayTracer) -> Broker {
        Self::start_with_tracer(
            machine,
            BaselineBuild::None {
                reason: "test".into(),
            },
            Settings::default(),
            Some(tracer),
        )
    }

    fn start_with_tracer(
        machine: FixtureMachine,
        build_state: BaselineBuild,
        settings: Settings,
        tracer: Option<ReplayTracer>,
    ) -> Broker {
        let net = crate::testkit::MemNet::default();
        let clock = Arc::new(FakeClock::default());
        let parent = Arc::new(FakeParent::default());
        let build = FakeBuild::new(build_state);
        let consent = Arc::new(ScriptedConsent::default());
        let machine = Arc::new(machine);
        let plans = Arc::new(Mutex::new(Vec::new()));
        let scans = Arc::new(Mutex::new(Vec::new()));
        let wiring = Wiring {
            link: net.link(),
            handler: RecordingFlow {
                inner: match tracer {
                    Some(tracer) => Flow::with_tracer(machine.clone(), Arc::new(tracer)),
                    None => Flow::new(machine.clone()),
                },
                plans: plans.clone(),
                scans: scans.clone(),
            },
            expected: expected(),
            parent: parent.clone(),
            consent: Arc::new(consent.clone()),
            host: Arc::new(FakeHost),
            clock: clock.clone(),
            build: Some(build.clone() as Arc<dyn BuildHandle>),
            settings,
            limits: test_limits(),
        };
        let join = std::thread::spawn(move || crate::serve::run(wiring));
        Broker {
            net,
            build,
            consent,
            parent,
            machine,
            plans,
            scans,
            join: Some(join),
        }
    }

    pub(crate) fn client(&self) -> crate::testkit::Client {
        let c = self.net.connect(Ok(()));
        c.send_line(HELLO);
        let hello = c.reply();
        assert_eq!(hello["id"], 1, "{hello}");
        c
    }

    pub(crate) fn exit(&mut self, timeout: Duration) -> Exit {
        let join = self.join.take().expect("the broker was running");
        let deadline = std::time::Instant::now() + timeout;
        while !join.is_finished() {
            assert!(
                std::time::Instant::now() < deadline,
                "the broker did not end"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        join.join().unwrap()
    }

    pub(crate) fn plan(&self) -> Arc<crate::plan::Plan> {
        self.plans.lock().unwrap().last().cloned().expect("a plan")
    }

    pub(crate) fn scan(&self) -> Arc<crate::session::ScanSlot<crate::scan::Scan>> {
        self.scans.lock().unwrap().last().cloned().expect("a scan")
    }
}

/// How long a heavy request (a harvest or a scan over the shipped baseline) may take in a debug build.
pub(crate) const LONG: Duration = Duration::from_secs(300);

/// Sends one request and answers its response, skipping the progress notifications it sends.
pub(crate) fn ask(c: &crate::testkit::Client, id: u64, method: &str, params: Value) -> Value {
    c.send_line(&request(id, method, &params));
    loop {
        let line = c
            .recv(LONG)
            .unwrap_or_else(|| panic!("no answer to {method}"));
        if line.get("id").and_then(Value::as_u64) == Some(id) {
            return line;
        }
    }
}

pub(crate) fn prepared(c: &crate::testkit::Client, id: u64, programs: &[ProgramId]) -> Value {
    ask(
        c,
        id,
        "uninstall.prepare",
        json!({ "program_ids": programs }),
    )
}

pub(crate) fn scan_session(
    c: &crate::testkit::Client,
    id: u64,
    session: &str,
    forced: bool,
) -> Value {
    ask(
        c,
        id,
        "leftovers.scan",
        json!({ "session_id": session, "forced": forced }),
    )
}

pub(crate) fn create_selected(
    c: &crate::testkit::Client,
    id: u64,
    scan: &str,
    selected: &[&str],
) -> Value {
    ask(
        c,
        id,
        "plan.create",
        json!({ "scan_id": scan, "selected": selected }),
    )
}

pub(crate) fn created_id(reply: &Value) -> String {
    reply["result"]["plan_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no plan id in {reply}"))
        .to_owned()
}

pub(crate) fn candidate_id(reply: &Value, index: usize) -> String {
    reply["result"]["items"][index]["candidate_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no candidate at {index} in {reply}"))
        .to_owned()
}

fn refusal_ids(reply: &Value) -> Vec<String> {
    reply["error"]["data"]["refusals"]
        .as_array()
        .unwrap_or_else(|| panic!("no refusals in {reply}"))
        .iter()
        .filter_map(|r| r["candidate_id"].as_str().map(str::to_owned))
        .collect()
}

/// The first top-level item a plan can select.
pub(crate) fn first_selectable(scan: &crate::scan::Scan) -> Candidate {
    scan.doc()
        .items
        .iter()
        .find(|candidate| {
            let decided = candidate
                .decision
                .as_ref()
                .is_some_and(|decision| decision.band != Band::Blocked);
            decided
                && candidate.action != Action::ReportOnly
                && resolve(
                    &candidate.target,
                    candidate.action,
                    candidate.object_fp.as_ref(),
                )
                .is_ok()
        })
        .expect("the scan has a selectable item")
        .clone()
}

// ---------------------------------------------------------------------------------------------------
// uninstall.prepare
// ---------------------------------------------------------------------------------------------------

/// Preparing a program that is not in the broker's inventory is `gone`, and no session is opened.
#[test]
fn prepare_refuses_a_program_that_is_not_in_the_inventory() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let reply = prepared(
        &c,
        2,
        &[ProgramId::machine(View::K64, "No Such App").unwrap()],
    );
    assert_eq!(kind(&reply), "gone", "{reply}");
    assert_eq!(reply["error"]["data"]["id"], "program", "{reply}");
    c.close();
    b.exit(SECS);
}

/// `prepare` harvests both routes and stores a fingerprint under the program id.
#[test]
fn prepare_answers_both_routes_and_stores_the_fingerprint() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let reply = prepared(&c, 2, &[broker_id(), medium_id()]);
    let programs = reply["result"]["programs"].as_array().unwrap();
    assert_eq!(programs.len(), 2, "{reply}");
    assert_eq!(programs[0]["route"], "broker", "{reply}");
    assert_eq!(
        programs[0]["command"],
        r#""C:\Program Files\Purge Test App\unins000.exe""#
    );
    assert_eq!(
        programs[0]["quiet_command"],
        r#""C:\Program Files\Purge Test App\unins000.exe" /S"#
    );
    assert_eq!(programs[1]["route"], "medium", "{reply}");
    assert!(
        programs[0]["fingerprint_summary"]["roots"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(b.machine.stored(&broker_id()).is_some());
    assert!(b.machine.stored(&medium_id()).is_some());
    let first: UninstallSessionId = programs[0]["session_id"].as_str().unwrap().parse().unwrap();
    let second: UninstallSessionId = programs[1]["session_id"].as_str().unwrap().parse().unwrap();
    assert_ne!(first, second);
    c.close();
    b.exit(SECS);
}

// ---------------------------------------------------------------------------------------------------
// uninstall.run and uninstall.observed
// ---------------------------------------------------------------------------------------------------

/// A medium-route session is never run by the broker.
#[test]
fn run_refuses_a_medium_route_session() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[medium_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reply = ask(
        &c,
        3,
        "uninstall.run",
        json!({ "session_id": session, "quiet": true }),
    );
    assert_eq!(kind(&reply), "wrong_route", "{reply}");
    assert_eq!(reply["error"]["data"]["route"], "medium", "{reply}");
    assert!(b.machine.runs().is_empty(), "nothing may run");
    c.close();
    b.exit(SECS);
}

/// The command `prepare` showed is the exact command the broker runs.
#[test]
fn run_runs_the_command_prepare_showed() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let program = &prepare["result"]["programs"][0];
    let session = program["session_id"].as_str().unwrap().to_owned();
    let shown = program["quiet_command"].as_str().unwrap().to_owned();
    let reply = run_approved(&b, &c, 3, &session, true);
    assert_eq!(reply["result"]["outcome"], "Success", "{reply}");
    assert_eq!(reply["result"]["verify_gone"]["passed"], true, "{reply}");
    assert_eq!(b.machine.runs(), vec![shown]);
    c.close();
    b.exit(SECS);
}

/// Everything the dialog says, in one string.
fn dialog_text(pages: &[Page]) -> String {
    let mut out = String::new();
    for page in pages {
        out.push_str(&page.instruction);
        out.push('\n');
        out.push_str(&page.content);
        out.push('\n');
        for extra in [&page.expanded, &page.footer, &page.verification] {
            out.push_str(extra.as_deref().unwrap_or_default());
            out.push('\n');
        }
        for button in &page.buttons {
            out.push('\n');
            out.push_str(&button.label);
        }
    }
    out
}

/// The reply with `id`, skipping notifications.
pub(crate) fn reply_to(c: &crate::testkit::Client, id: u64) -> Value {
    loop {
        let line = c.recv(LONG).expect("an answer");
        if line.get("id").and_then(Value::as_u64) == Some(id) {
            return line;
        }
    }
}

/// Sends `uninstall.run`, waits for the broker's dialog, answers it and returns the reply.
pub(crate) fn run_answering(
    b: &Broker,
    c: &crate::testkit::Client,
    id: u64,
    session: &str,
    quiet: bool,
    answer: Answer,
) -> Value {
    c.send_line(&request(
        id,
        "uninstall.run",
        &json!({ "session_id": session, "quiet": quiet, "restore_point": "high_risk" }),
    ));
    assert!(b.consent.wait_open(SECS), "the dialog did not open");
    b.consent.answer(answer);
    reply_to(c, id)
}

pub(crate) fn run_approved(
    b: &Broker,
    c: &crate::testkit::Client,
    id: u64,
    session: &str,
    quiet: bool,
) -> Value {
    run_answering(b, c, id, session, quiet, Answer::Approved)
}

/// `uninstall.run` asks the broker's own dialog first (review M3-R2 M1): drawn from the session's frozen
/// command, with nothing started while it is open, and that exact command started after the approval.
#[test]
fn run_asks_a_dialog_drawn_from_the_frozen_command_before_it_starts_anything() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    b.consent.announce_shown();
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let program = &prepare["result"]["programs"][0];
    let session = program["session_id"].as_str().unwrap().to_owned();
    let frozen = program["quiet_command"].as_str().unwrap().to_owned();

    c.send_line(&request(
        3,
        "uninstall.run",
        &json!({ "session_id": session, "quiet": true, "restore_point": "always" }),
    ));
    assert!(b.consent.wait_open(SECS), "the dialog did not open");
    assert!(
        b.machine.runs().is_empty(),
        "nothing starts while it is open"
    );

    let pages = b.consent.pages();
    let text = dialog_text(&pages);
    assert!(text.contains(BROKER_NAME), "{text}");
    assert!(
        text.contains(&format!(r"{BROKER_DIR}\unins000.exe")),
        "{text}"
    );
    assert!(text.contains(r#"Arguments: "/S""#), "{text}");
    assert!(text.contains("Mode: quiet"), "{text}");
    assert!(
        text.contains("Restore point for the leftover cleanup that follows: always"),
        "{text}"
    );
    assert!(text.contains("Signed by:"), "{text}");
    assert_eq!(b.consent.primary(), 100);
    let last = pages.last().unwrap();
    assert_eq!(last.buttons.len(), 1);
    assert_eq!(last.default_button, None, "Cancel is the default");
    // The same dialog as a sheet, for a consent that draws with the toolkit: the pages' words.
    let sheet = b
        .consent
        .sheet()
        .expect("the handler asks with the sheet too");
    assert_eq!(sheet.instruction, last.instruction);
    assert_eq!(sheet.approve, last.buttons[0].label);
    assert_eq!(Some(&sheet.footer), last.footer.as_ref());
    assert_eq!(sheet.verification, last.verification);
    for block in sheet.blocks.iter().filter(|b| !b.is_heading()) {
        assert!(text.contains(block.text()), "{:?}", block.text());
    }

    let shown = c.reply();
    assert_eq!(shown["method"], "consent.shown", "{shown}");
    assert_eq!(shown["params"]["request"], 3);
    let code = shown["params"]["code"].as_str().unwrap().to_owned();
    assert!(pages[0].footer.as_deref().unwrap().contains(&code));

    b.consent.answer(Answer::Approved);
    let reply = reply_to(&c, 3);
    assert_eq!(reply["result"]["outcome"], "Success", "{reply}");
    assert_eq!(b.machine.runs(), vec![frozen]);
    c.close();
    b.exit(SECS);
}

/// The interactive command is shown as interactive, and it is the one that runs.
#[test]
fn the_interactive_dialog_shows_the_interactive_command() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let program = &prepare["result"]["programs"][0];
    let session = program["session_id"].as_str().unwrap().to_owned();
    let frozen = program["command"].as_str().unwrap().to_owned();
    c.send_line(&request(
        3,
        "uninstall.run",
        &json!({ "session_id": session, "quiet": false }),
    ));
    assert!(b.consent.wait_open(SECS));
    let text = dialog_text(&b.consent.pages());
    assert!(text.contains("Mode: interactive"), "{text}");
    assert!(text.contains("Arguments: none"), "{text}");
    assert!(text.contains("Restore point: not asked for here"), "{text}");
    b.consent.answer(Answer::Approved);
    let reply = reply_to(&c, 3);
    assert_eq!(reply["result"]["outcome"], "Success", "{reply}");
    assert_eq!(b.machine.runs(), vec![frozen]);
    c.close();
    b.exit(SECS);
}

/// A declined dialog starts nothing and answers `consent_declined`; the session is not spent.
#[test]
fn a_declined_dialog_starts_nothing_and_the_session_stays_usable() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let declined = run_answering(&b, &c, 3, &session, true, Answer::Declined);
    assert_eq!(kind(&declined), "consent_declined", "{declined}");
    assert!(b.machine.runs().is_empty(), "nothing may start");

    let again = run_approved(&b, &c, 4, &session, true);
    assert_eq!(again["result"]["outcome"], "Success", "{again}");
    assert_eq!(b.machine.runs().len(), 1);
    c.close();
    b.exit(SECS);
}

/// No dialog is asked for a request the broker refuses before it.
#[test]
fn a_refusal_before_the_dialog_asks_nothing() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[medium_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reply = ask(
        &c,
        3,
        "uninstall.run",
        json!({ "session_id": session, "quiet": true }),
    );
    assert_eq!(kind(&reply), "wrong_route", "{reply}");
    assert!(!b.consent.wait_open(Duration::from_millis(100)));
    assert!(b.machine.runs().is_empty());
    c.close();
    b.exit(SECS);
}

/// A pipe lost while the dialog is open closes it as Cancel: nothing starts.
#[test]
fn the_loss_of_the_pipe_while_the_dialog_is_open_starts_nothing() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    c.send_line(&request(
        3,
        "uninstall.run",
        &json!({ "session_id": session, "quiet": true }),
    ));
    assert!(b.consent.wait_open(SECS));
    c.close();
    assert_eq!(b.exit(SECS).reason, ExitReason::PipeLost);
    assert!(b.consent.closed_by_broker());
    assert!(b.machine.runs().is_empty());
}

/// A parent lost while the dialog is open closes it as Cancel: nothing starts.
#[test]
fn the_loss_of_the_parent_while_the_dialog_is_open_starts_nothing() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    c.send_line(&request(
        3,
        "uninstall.run",
        &json!({ "session_id": session, "quiet": true }),
    ));
    assert!(b.consent.wait_open(SECS));
    b.parent.exit();
    assert_eq!(b.exit(SECS).reason, ExitReason::ParentLost);
    assert!(b.consent.closed_by_broker());
    assert!(b.machine.runs().is_empty());
}

/// A failed uninstaller is `uninstall_failed`, and the next scan is forced with nothing preselected.
#[test]
fn a_failed_uninstaller_offers_a_forced_scan_with_nothing_preselected() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    b.machine.script(ScriptedRun {
        outcome: RunOutcome::Failed,
        exit_code: Some(1603),
        verify: VerifyGone::new(false, true, false),
        ..ScriptedRun::default()
    });
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reply = run_approved(&b, &c, 3, &session, true);
    assert_eq!(kind(&reply), "uninstall_failed", "{reply}");
    assert_eq!(reply["error"]["data"]["exit_code"], 1603, "{reply}");
    assert_eq!(reply["error"]["data"]["forced_offered"], true, "{reply}");

    let scan = scan_session(&c, 4, &session, false);
    assert_eq!(scan["result"]["mode"], "forced", "{scan}");
    assert_eq!(scan["result"]["counts"]["preselected"], 0, "{scan}");
    c.close();
    b.exit(SECS);
}

/// A failed uninstaller gives forced mode even when the program did vanish.
#[test]
fn a_failed_uninstaller_is_forced_even_when_the_program_is_gone() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    b.machine.script(ScriptedRun {
        outcome: RunOutcome::Failed,
        exit_code: Some(1),
        verify: VerifyGone::new(true, true, true),
        ..ScriptedRun::default()
    });
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run = run_approved(&b, &c, 3, &session, true);
    assert_eq!(kind(&run), "uninstall_failed", "{run}");
    let scan = scan_session(&c, 4, &session, false);
    assert_eq!(scan["result"]["mode"], "forced", "{scan}");
    assert_eq!(scan["result"]["counts"]["preselected"], 0, "{scan}");
    c.close();
    b.exit(SECS);
}

/// A planted `%ProgramData%` in `HKCU\Environment` must not turn a machine-scope command into a
/// broker-route one, and the broker must never run that session (review M3-R2 B1).
#[test]
fn a_planted_user_environment_keeps_a_machine_command_medium() {
    let mut fx = app_fixture();
    {
        let facts = fx.system_mut();
        facts.machine_env = facts.env.clone();
        facts
            .env
            .insert("PROGRAMDATA".into(), r"C:\Users\tester\planted".into());
    }
    fx.add_file(r"C:\Windows\System32\cmd.exe", 1);
    fx.add_file(r"C:\ProgramData\Vendor\uninstall.cmd", 1);
    fx.set_admin_only_roots(vec![
        r"C:\Program Files".into(),
        r"C:\Program Files (x86)".into(),
        r"C:\Windows".into(),
        r"C:\ProgramData".into(),
    ]);
    let key = format!(r"{UNINSTALL}\Planted App_is1");
    fx.set_value(&key, "DisplayName", RegData::from_sz("Planted App"));
    fx.set_value(
        &key,
        "UninstallString",
        RegData::from_sz(
            r#""C:\Windows\System32\cmd.exe" /d /c "%ProgramData%\Vendor\uninstall.cmd""#,
        ),
    );
    let id = ProgramId::machine(View::K64, "Planted App_is1").expect("program id");

    let mut b = Broker::start(FixtureMachine::new(fx));
    let c = b.client();
    let prepare = prepared(&c, 2, &[id]);
    assert_eq!(
        prepare["result"]["programs"][0]["route"], "medium",
        "a value in HKCU\\Environment changed the command: {prepare}"
    );
    assert!(
        prepare["result"]["programs"][0]["command"]
            .as_str()
            .is_some_and(|command| !command.contains("planted")),
        "the planted path was shown as the command: {prepare}"
    );
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run = ask(
        &c,
        3,
        "uninstall.run",
        json!({ "session_id": session, "quiet": false }),
    );
    assert_eq!(kind(&run), "wrong_route", "{run}");
    c.close();
    b.exit(SECS);
}

/// An admin-only interpreter whose script a standard user can replace stays medium (review M3-R2 M2).
#[test]
fn a_user_writable_script_under_an_admin_only_interpreter_is_medium() {
    let mut fx = app_fixture();
    fx.add_file(r"C:\Windows\System32\cmd.exe", 1);
    fx.add_file(r"C:\Users\tester\AppData\Local\Planted\uninstall.cmd", 1);
    let key = format!(r"{UNINSTALL}\Planted Script_is1");
    fx.set_value(&key, "DisplayName", RegData::from_sz("Planted Script"));
    fx.set_value(
        &key,
        "UninstallString",
        RegData::from_sz(
            r#""C:\Windows\System32\cmd.exe" /d /c "C:\Users\tester\AppData\Local\Planted\uninstall.cmd""#,
        ),
    );
    let id = ProgramId::machine(View::K64, "Planted Script_is1").expect("program id");
    let mut b = Broker::start(FixtureMachine::new(fx));
    let c = b.client();
    let prepare = prepared(&c, 2, &[id]);
    assert_eq!(
        prepare["result"]["programs"][0]["route"], "medium",
        "a user-writable script was routed to the broker: {prepare}"
    );
    c.close();
    b.exit(SECS);
}

/// `uninstall.observed` refuses a broker-route session, so a failed `uninstall.run` cannot be raised to
/// a `post` scan by a later observation (review M3-R2 M3).
#[test]
fn observed_cannot_raise_a_failed_broker_run() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    b.machine.script(ScriptedRun {
        outcome: RunOutcome::Failed,
        exit_code: Some(1),
        verify: VerifyGone::new(true, true, true),
        ..ScriptedRun::default()
    });
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run = run_approved(&b, &c, 3, &session, true);
    assert_eq!(kind(&run), "uninstall_failed", "{run}");
    let observed = ask(
        &c,
        4,
        "uninstall.observed",
        json!({ "session_id": session, "outcome": "Success" }),
    );
    assert_eq!(kind(&observed), "wrong_route", "{observed}");
    let scan = scan_session(&c, 5, &session, false);
    assert_eq!(scan["result"]["mode"], "forced", "{scan}");
    assert_eq!(scan["result"]["counts"]["preselected"], 0, "{scan}");
    c.close();
    b.exit(SECS);
}

/// The first passing observation records the window; a later one leaves it unchanged (ruling on
/// flagged point 7).
#[test]
fn an_observation_records_the_window_once() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    b.machine.scripted_verify(VerifyGone::new(true, true, true));
    let c = b.client();
    let prepare = prepared(&c, 2, &[medium_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    ask(
        &c,
        3,
        "uninstall.observed",
        json!({ "session_id": session, "outcome": "Success" }),
    );
    let first = b
        .machine
        .stored(&medium_id())
        .expect("the observation writes the fingerprint back")
        .window
        .t_end
        .expect("a window");
    std::thread::sleep(Duration::from_millis(20));
    ask(
        &c,
        4,
        "uninstall.observed",
        json!({ "session_id": session, "outcome": "Success" }),
    );
    let second = b
        .machine
        .stored(&medium_id())
        .expect("the observation writes the fingerprint back")
        .window
        .t_end
        .expect("a window");
    assert_eq!(first, second, "a later observation moved the window's end");
    let scan = scan_session(&c, 5, &session, false);
    assert_eq!(scan["result"]["mode"], "post", "{scan}");
    c.close();
    b.exit(SECS);
}

/// A scan after a successful run is `post`; asking for forced lowers it.
#[test]
fn a_successful_run_scans_post_and_forced_lowers_it() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run = run_approved(&b, &c, 3, &session, true);
    assert_eq!(run["result"]["outcome"], "Success", "{run}");

    let post = scan_session(&c, 4, &session, false);
    assert_eq!(post["result"]["mode"], "post", "{post}");
    let forced = scan_session(&c, 5, &session, true);
    assert_eq!(forced["result"]["mode"], "forced", "{forced}");
    assert_eq!(forced["result"]["counts"]["preselected"], 0, "{forced}");
    c.close();
    b.exit(SECS);
}

/// `uninstall.observed` runs the broker's own verify-gone for a medium-route session.
#[test]
fn observed_answers_the_brokers_own_verify_gone() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    b.machine
        .scripted_verify(VerifyGone::new(true, true, false));
    let c = b.client();
    let prepare = prepared(&c, 2, &[medium_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reply = ask(
        &c,
        3,
        "uninstall.observed",
        json!({ "session_id": session }),
    );
    assert_eq!(reply["result"]["verify_gone"]["arp_gone"], true, "{reply}");
    assert_eq!(reply["result"]["verify_gone"]["passed"], false, "{reply}");
    let scan = scan_session(&c, 4, &session, false);
    assert_eq!(scan["result"]["mode"], "forced", "{scan}");
    c.close();
    b.exit(SECS);
}

/// The medium route's normal path: `prepare`, the engine's run, `observed`, then a `post` scan. The
/// observation records the window `prepare`'s harvest opened, so the pipeline accepts `post` (only
/// `uninstall.run` recorded one before).
#[test]
fn observed_records_the_window_a_post_scan_needs() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    b.machine.scripted_verify(VerifyGone::new(true, true, true));
    let c = b.client();
    let prepare = prepared(&c, 2, &[medium_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reply = ask(
        &c,
        3,
        "uninstall.observed",
        json!({ "session_id": session, "outcome": "Success" }),
    );
    assert!(reply["result"]["verify_gone"].is_object(), "{reply}");

    let stored = b
        .machine
        .stored(&medium_id())
        .expect("the observation writes the fingerprint back");
    let (start, end) = (stored.window.t_start, stored.window.t_end);
    assert!(
        start.is_some(),
        "the observation recorded no window: {stored:?}"
    );
    assert!(
        end.is_some(),
        "the observation left the window open: {stored:?}"
    );
    assert!(end >= start, "the window ends before it starts: {stored:?}");

    let scan = scan_session(&c, 4, &session, false);
    assert_eq!(scan["result"]["mode"], "post", "{scan}");
    c.close();
    b.exit(SECS);
}

/// A failed report records no window and the scan stays forced, even when the program is gone: the
/// same rule as after a failed run the broker made itself.
#[test]
fn a_failed_observation_records_no_window_and_scans_forced() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    b.machine.scripted_verify(VerifyGone::new(true, true, true));
    let c = b.client();
    let prepare = prepared(&c, 2, &[medium_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reply = ask(
        &c,
        3,
        "uninstall.observed",
        json!({ "session_id": session, "outcome": "Failed" }),
    );
    assert!(
        reply["result"]["verify_gone"]["passed"].as_bool().unwrap(),
        "{reply}"
    );

    let stored = b
        .machine
        .stored(&medium_id())
        .expect("the observation writes the fingerprint back");
    assert_eq!(stored.window.t_start, None);
    assert_eq!(stored.window.t_end, None);

    let scan = scan_session(&c, 4, &session, false);
    assert_eq!(scan["result"]["mode"], "forced", "{scan}");
    assert_eq!(scan["result"]["counts"]["preselected"], 0, "{scan}");
    c.close();
    b.exit(SECS);
}

/// The medium engine's report of its own run (`outcome`): a failure makes the scan `forced` with
/// nothing preselected even though the broker's verify-gone passes; a success is never believed alone
/// (a failed verify-gone is forced whatever the client says); an absent report keeps the old rule; and
/// a success with a passing verify-gone is `post`. The report can only make the scan safer.
#[test]
fn observed_outcome_can_only_make_the_scan_safer() {
    let gone = VerifyGone::new(true, true, true);
    let still_there = VerifyGone::new(true, true, false);
    for (outcome, verify, expected) in [
        (Some("Failed"), gone, "forced"),
        (Some("Cancelled"), gone, "forced"),
        (Some("TimedOut"), gone, "forced"),
        (Some("Success"), still_there, "forced"),
        (None, still_there, "forced"),
        (Some("Success"), gone, "post"),
        (Some("SuccessReboot"), gone, "post"),
        (None, gone, "post"),
    ] {
        let mut b = Broker::start(FixtureMachine::new(app_fixture()));
        b.machine.scripted_verify(verify);
        let c = b.client();
        let prepare = prepared(&c, 2, &[medium_id()]);
        let session = prepare["result"]["programs"][0]["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let params = match outcome {
            Some(outcome) => json!({ "session_id": session, "outcome": outcome }),
            None => json!({ "session_id": session }),
        };
        let reply = ask(&c, 3, "uninstall.observed", params);
        assert!(reply["result"]["verify_gone"].is_object(), "{reply}");
        let scan = scan_session(&c, 4, &session, false);
        assert_eq!(scan["result"]["mode"], expected, "{outcome:?}: {scan}");
        if expected == "forced" {
            assert_eq!(
                scan["result"]["counts"]["preselected"], 0,
                "{outcome:?}: nothing is preselected in the forced mode: {scan}"
            );
        }
        c.close();
        b.exit(SECS);
    }
}

/// An outcome the engine cannot have produced is refused, and so is a field the request does not have.
#[test]
fn observed_refuses_an_outcome_it_does_not_know() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[medium_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for params in [
        json!({ "session_id": session, "outcome": "great" }),
        json!({ "session_id": session, "outcome": 0 }),
        json!({ "session_id": session, "exit_code": 0 }),
    ] {
        let reply = ask(&c, 3, "uninstall.observed", params);
        assert!(reply.get("error").is_some(), "{reply}");
    }
    c.close();
    b.exit(SECS);
}
// ---------------------------------------------------------------------------------------------------
// leftovers.stored and a scan from a stored fingerprint
// ---------------------------------------------------------------------------------------------------

#[test]
fn stored_lists_only_programs_with_a_fingerprint() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    assert_eq!(prepare["result"]["programs"].as_array().unwrap().len(), 1);
    let reply = ask(
        &c,
        3,
        "leftovers.stored",
        json!({ "program_ids": [broker_id(), medium_id()] }),
    );
    let stored = reply["result"]["stored"].as_array().unwrap();
    assert_eq!(stored.len(), 1, "{reply}");
    assert_eq!(stored[0], broker_id().to_string(), "{reply}");
    c.close();
    b.exit(SECS);
}

#[test]
fn a_stored_fingerprint_is_scanned_in_the_external_mode() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    prepared(&c, 2, &[broker_id()]);
    let reply = ask(
        &c,
        3,
        "leftovers.scan",
        json!({ "program_id": broker_id() }),
    );
    assert_eq!(reply["result"]["mode"], "external", "{reply}");
    assert!(reply["result"]["scan_id"].is_string(), "{reply}");

    // A program with no stored fingerprint is gone, not an empty scan.
    let gone = ask(
        &c,
        4,
        "leftovers.scan",
        json!({ "program_id": medium_id() }),
    );
    assert_eq!(kind(&gone), "gone", "{gone}");
    assert_eq!(gone["error"]["data"]["id"], "program", "{gone}");
    c.close();
    b.exit(SECS);
}

// ---------------------------------------------------------------------------------------------------
// scan.candidates and candidate.explain
// ---------------------------------------------------------------------------------------------------

#[test]
fn candidates_come_in_pages_and_a_gone_scan_is_gone() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan = scan_session(&c, 3, &session, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();

    let first = ask(
        &c,
        4,
        "scan.candidates",
        json!({ "scan_id": scan_id, "offset": 0, "limit": 1 }),
    );
    let total = first["result"]["total"].as_u64().unwrap();
    assert!(total >= 1, "{first}");
    assert_eq!(
        first["result"]["items"].as_array().unwrap().len(),
        1,
        "{first}"
    );
    if total >= 2 {
        let second = ask(
            &c,
            5,
            "scan.candidates",
            json!({ "scan_id": scan_id, "offset": 1, "limit": 1 }),
        );
        assert_eq!(second["result"]["offset"], 1, "{second}");
        assert_ne!(
            first["result"]["items"][0]["candidate_id"],
            second["result"]["items"][0]["candidate_id"]
        );
    }
    let past = ask(
        &c,
        6,
        "scan.candidates",
        json!({ "scan_id": scan_id, "offset": 100000, "limit": 500 }),
    );
    assert_eq!(
        past["result"]["items"].as_array().unwrap().len(),
        0,
        "{past}"
    );

    let gone = ask(
        &c,
        7,
        "scan.candidates",
        json!({
            "scan_id": purge_rpc::methods::ScanId::from_bits(1).to_string(),
            "offset": 0,
            "limit": 1
        }),
    );
    assert_eq!(kind(&gone), "gone", "{gone}");
    assert_eq!(gone["error"]["data"]["id"], "scan", "{gone}");
    c.close();
    b.exit(SECS);
}

#[test]
fn explain_refuses_a_candidate_of_another_scan() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan = scan_session(&c, 3, &session, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let page = ask(
        &c,
        4,
        "scan.candidates",
        json!({ "scan_id": scan_id, "offset": 0, "limit": 1 }),
    );
    let id = candidate_id(&page, 0);
    let ok = ask(
        &c,
        5,
        "candidate.explain",
        json!({ "scan_id": scan_id, "candidate_id": id }),
    );
    assert!(ok["result"]["evidence"].is_array(), "{ok}");

    let other = ask(
        &c,
        6,
        "candidate.explain",
        json!({ "scan_id": scan_id, "candidate_id": CandidateRef::from_bits(0x1234).to_string() }),
    );
    assert_eq!(kind(&other), "gone", "{other}");
    assert_eq!(other["error"]["data"]["id"], "candidate", "{other}");
    c.close();
    b.exit(SECS);
}

// ---------------------------------------------------------------------------------------------------
// plan.create
// ---------------------------------------------------------------------------------------------------

/// A plan is built from this scan's item and reports the scan's plan hash and the confirm code.
#[test]
fn plan_create_holds_the_frozen_plan_the_response_describes() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan = scan_session(&c, 3, &session, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let item = first_selectable(&b.scan().scan).id.0.clone();

    let reply = create_selected(&c, 4, &scan_id, &[&item]);
    assert_eq!(reply["result"]["counts"]["items"], 1, "{reply}");
    let plan = b.plan();
    assert_eq!(
        plan.bound().scan().plan_hash,
        reply["result"]["plan_hash"].as_str().unwrap()
    );
    assert_eq!(plan.bound().scan().plan_hash, b.scan().scan.doc().plan_hash);
    assert_eq!(plan.bound().items().len(), 1);
    assert_eq!(
        plan.bound().scan().items[plan.bound().items()[0].index]
            .id
            .0,
        item
    );
    assert_eq!(
        plan.code.to_string(),
        reply["result"]["code"].as_str().unwrap()
    );
    assert_eq!(
        plan.bound().selection_hash(),
        purge_exec::plan_in::selection_hash([&CandidateId(item.clone())])
    );
    // The review page's attention list is the dialog's, item for item.
    let consent = crate::consent::view::view(
        plan.bound(),
        &crate::consent::view::Facts {
            app_name: BROKER_NAME.into(),
            restorable_until: None,
            restore_point: false,
            delete_after: false,
        },
    )
    .expect("the view");
    let attention = reply["result"]["attention"].as_array().unwrap();
    assert_eq!(attention.len(), consent.attention.len(), "{reply}");
    let ids: Vec<&str> = attention
        .iter()
        .map(|item| item["candidate_id"].as_str().unwrap())
        .collect();
    let expected: Vec<&str> = consent
        .attention
        .iter()
        .map(|entry| entry.id.as_str())
        .collect();
    assert_eq!(ids, expected);
    c.close();
    b.exit(SECS);
}

/// The preselected form uses exactly the scan's Safe preselection; none means a refusal.
#[test]
fn plan_create_preselected_follows_the_scan() {
    let mut b = Broker::start_with_settings(FixtureMachine::new(app_fixture()), shipped_settings());
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run = run_approved(&b, &c, 3, &session, true);
    assert_eq!(run["result"]["outcome"], "Success", "{run}");
    let scan = scan_session(&c, 4, &session, false);
    assert_eq!(scan["result"]["mode"], "post", "{scan}");
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let preselected = scan["result"]["counts"]["preselected"].as_u64().unwrap();
    let reply = ask(
        &c,
        5,
        "plan.create",
        json!({ "scan_id": scan_id, "preselected": true }),
    );
    assert!(
        preselected > 0,
        "the post scan preselects some Safe items: {scan}"
    );
    assert_eq!(
        reply["result"]["counts"]["items"].as_u64().unwrap(),
        preselected,
        "{reply}"
    );
    assert_eq!(
        reply["result"]["counts"]["preselected"].as_u64().unwrap(),
        preselected
    );
    assert_eq!(reply["result"]["counts"]["ticked"], 0);
    c.close();
    b.exit(SECS);
}

/// A second plan of the same scan is refused until the first is taken; then a new one may be made.
#[test]
fn a_plan_cannot_be_created_twice_from_one_scan() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan = scan_session(&c, 3, &session, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let item = first_selectable(&b.scan().scan).id.0.clone();
    let first = create_selected(&c, 4, &scan_id, &[&item]);
    let plan_id = created_id(&first);
    let second = create_selected(&c, 5, &scan_id, &[&item]);
    assert_eq!(kind(&second), "plan_refused", "{second}");
    assert!(
        second["error"]["data"]["refusals"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("exists already")
    );

    // M3-EXEC takes the plan and releases the scan; retrying after a declined dialog works.
    let _taken = ask(
        &c,
        6,
        "plan.execute",
        json!({ "plan_id": plan_id, "restore_point": "off" }),
    );
    let third = create_selected(&c, 7, &scan_id, &[&item]);
    assert!(third["result"]["plan_id"].is_string(), "{third}");
    c.close();
    b.exit(SECS);
}

/// An id of another scan is refused with its reason, not silently dropped.
#[test]
fn plan_create_refuses_ids_that_are_not_of_this_scan() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan = scan_session(&c, 3, &session, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let unknown = CandidateRef::from_bits(0xabcd).to_string();
    let absorbed = b.scan().scan.doc().absorbed.first().map(|c| c.id.0.clone());
    let mut selection = vec![unknown.as_str()];
    if let Some(id) = absorbed.as_deref() {
        selection.push(id);
    }
    let reply = create_selected(&c, 4, &scan_id, &selection);
    assert_eq!(kind(&reply), "plan_refused", "{reply}");
    let refused = refusal_ids(&reply);
    assert!(refused.contains(&unknown), "{reply}");
    if let Some(id) = absorbed {
        assert!(refused.contains(&id), "{reply}");
    }
    assert!(b.plans.lock().unwrap().is_empty());
    c.close();
    b.exit(SECS);
}

/// A blocked item is refused with its reason.
#[test]
fn plan_create_refuses_a_blocked_item() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan = scan_session(&c, 3, &session, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let blocked = b
        .scan()
        .scan
        .doc()
        .items
        .iter()
        .find(|candidate| {
            candidate
                .decision
                .as_ref()
                .is_some_and(|decision| decision.band == Band::Blocked)
        })
        .map(|candidate| candidate.id.0.clone());
    let Some(blocked) = blocked else {
        c.close();
        b.exit(SECS);
        return;
    };
    let reply = create_selected(&c, 4, &scan_id, &[&blocked]);
    assert_eq!(kind(&reply), "plan_refused", "{reply}");
    assert_eq!(refusal_ids(&reply), vec![blocked.clone()], "{reply}");
    c.close();
    b.exit(SECS);
}

/// A scan id of another broker is not this broker's: it is `gone`.
#[test]
fn ids_of_another_broker_are_gone() {
    let mut first = Broker::start(FixtureMachine::new(app_fixture()));
    let c1 = first.client();
    let prepare = prepared(&c1, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan = scan_session(&c1, 3, &session, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    c1.close();
    first.exit(SECS);

    let mut second = Broker::start(FixtureMachine::new(app_fixture()));
    let c2 = second.client();
    let reply = ask(&c2, 2, "leftovers.scan", json!({ "session_id": session }));
    assert_eq!(kind(&reply), "gone", "{reply}");
    assert_eq!(reply["error"]["data"]["id"], "uninstall_session", "{reply}");
    let plan = ask(
        &c2,
        3,
        "plan.create",
        json!({ "scan_id": scan_id, "preselected": true }),
    );
    assert_eq!(kind(&plan), "gone", "{plan}");
    assert_eq!(plan["error"]["data"]["id"], "scan", "{plan}");
    c2.close();
    second.exit(SECS);
}

/// An item the executor cannot quarantine is refused with its reason.
#[test]
fn plan_create_refuses_an_item_the_executor_cannot_quarantine() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan = scan_session(&c, 3, &session, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let item = first_selectable(&b.scan().scan).id.0.clone();
    b.machine.refuse_unstorable(vec![Refusal {
        candidate_id: item.parse().ok(),
        reason: "this volume cannot hold a quarantine".into(),
    }]);
    let reply = create_selected(&c, 4, &scan_id, &[&item]);
    assert_eq!(kind(&reply), "plan_refused", "{reply}");
    assert_eq!(refusal_ids(&reply), vec![item.clone()], "{reply}");
    c.close();
    b.exit(SECS);
}

/// A plan that would pass the quarantine cap is refused with the cap's numbers.
#[test]
fn plan_create_refuses_a_plan_over_the_cap() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan = scan_session(&c, 3, &session, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let item = first_selectable(&b.scan().scan).id.0.clone();
    b.machine.cap(ErrorObject::server(ErrorData::CapExceeded {
        volume: r"C:\".into(),
        used: 9,
        needed: 10,
        cap: 12,
    }));
    let reply = create_selected(&c, 4, &scan_id, &[&item]);
    assert_eq!(kind(&reply), "cap_exceeded", "{reply}");
    assert_eq!(reply["error"]["data"]["cap"], 12, "{reply}");
    c.close();
    b.exit(SECS);
}

/// No client value can pose as a path or a document: the params refuse what they do not know.
#[test]
fn plan_create_takes_ids_only() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let reply = ask(
        &c,
        2,
        "plan.create",
        json!({
            "scan_id": "s-0000000000000001",
            "preselected": true,
            "scan": { "items": [] }
        }),
    );
    assert_eq!(reply["error"]["code"], -32602, "{reply}");
    c.close();
    b.exit(SECS);
}

// ---------------------------------------------------------------------------------------------------
// The scan's own checks
// ---------------------------------------------------------------------------------------------------

/// The broker's scan of the fixture equals the CLI's scan of the same fixture.
#[test]
fn the_broker_scan_equals_the_cli_scan() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _scan = scan_session(&c, 3, &session, true);
    let broker_scan = b.scan();
    let fingerprint = b.machine.stored(&broker_id()).expect("the fingerprint");
    let cli = pipeline::scan(
        b.machine.sources(),
        &fingerprint,
        ScanMode::Forced,
        None,
        &Settings::default(),
        &mut |_| {},
    )
    .expect("the CLI scan runs");
    assert_eq!(*broker_scan.scan.doc(), cli.built.scan);
    c.close();
    b.exit(SECS);
}

/// A scan with two candidates sharing an id, or one whose id is not the wire form, is not served.
#[test]
fn a_scan_with_a_shared_or_malformed_candidate_id_is_refused() {
    let fixture = app_fixture();
    let fingerprint = pipeline::harvest(
        pipeline::Sources::of(&fixture),
        &broker_id().to_string(),
        purge_identity::kbdata::Kb::shipped(),
        &Settings::default(),
        &mut |_| {},
    )
    .expect("the harvest")
    .report
    .fingerprint;
    let scanned = pipeline::scan(
        pipeline::Sources::of(&fixture),
        &fingerprint,
        ScanMode::Forced,
        None,
        &Settings::default(),
        &mut |_| {},
    )
    .expect("the scan");
    assert!(crate::scan::check_unique(&scanned.built.scan).is_ok());
    let mut doubled = scanned.built.scan.clone();
    let first = doubled.items[0].clone();
    doubled.absorbed.push(first);
    let error = crate::scan::check_unique(&doubled).expect_err("a shared id is refused");
    assert_eq!(error.data.map(|data| data.kind()), Some("plan_refused"));
    let mut malformed = scanned.built.scan.clone();
    malformed.items[0].id = CandidateId("not-an-id".into());
    assert!(crate::scan::check_unique(&malformed).is_err());
}

// ---------------------------------------------------------------------------------------------------
// The baseline build
// ---------------------------------------------------------------------------------------------------

/// A scan made while the local baseline is building is offered again when it completes.
#[test]
fn a_scan_made_during_the_build_is_offered_again() {
    let mut b = Broker::start_with(
        FixtureMachine::new(app_fixture()),
        BaselineBuild::Building {
            parts: vec!["S1".into()],
            scan_waiting: false,
        },
    );
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan = scan_session(&c, 3, &session, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    b.build.set(BaselineBuild::Done { rescan: true });
    let changed = c.recv(SECS).expect("baseline.changed");
    assert_eq!(changed["method"], "baseline.changed", "{changed}");
    assert_eq!(
        changed["params"]["rescan_offered"],
        json!([scan_id]),
        "{changed}"
    );
    c.close();
    b.exit(SECS);
}

// ---------------------------------------------------------------------------------------------------
// M4-RPC: the arms later packages fill
// ---------------------------------------------------------------------------------------------------

/// A `runtime` error whose message says the method is not available yet.
fn assert_not_available_yet(reply: &Value) {
    assert_eq!(reply["error"]["data"]["kind"], "runtime", "{reply}");
    let message = reply["error"]["data"]["message"].as_str().unwrap_or("");
    assert!(
        message.contains(purge_rpc::error::NOT_AVAILABLE_YET),
        "{reply}"
    );
}

/// `fingerprints.refresh` and `fingerprints.state` are on the wire and answer "not available yet"
/// until M4-PREHARVEST; the folder form of `leftovers.scan` is M4-FORCE-ENGINE's (`force_tests`). A refresh that names
/// another account's program is `gone` before it reaches its arm, like every request with ids.
#[test]
fn the_m4_stub_arms_answer_not_available_yet() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    assert_not_available_yet(&ask(&c, 2, "fingerprints.refresh", json!({})));
    assert_not_available_yet(&ask(
        &c,
        3,
        "fingerprints.refresh",
        json!({ "program_ids": [broker_id()] }),
    ));
    assert_not_available_yet(&ask(&c, 4, "fingerprints.state", json!({})));
    let path = ask(
        &c,
        5,
        "leftovers.scan",
        json!({ "path": r"C:\Program Files\Purge Test App" }),
    );
    // M4-FORCE-ENGINE filled the folder arm: an installed program's folder is refused by reason.
    assert_eq!(path["error"]["data"]["kind"], "runtime", "{path}");
    assert_eq!(
        path["error"]["data"]["refused"]["code"], "other_app",
        "{path}"
    );
    let other = ask(
        &c,
        6,
        "fingerprints.refresh",
        json!({ "program_ids": ["HKU:S-1-5-21-9-9-9-1002|64|Other_is1"] }),
    );
    assert_eq!(other["error"]["data"]["kind"], "gone", "{other}");
    // A path the wire form refuses never reaches the broker's arm.
    let bad = ask(
        &c,
        7,
        "leftovers.scan",
        json!({ "path": r"\\?\C:\Windows" }),
    );
    assert_eq!(bad["error"]["code"], -32602, "{bad}");
    c.close();
    b.exit(SECS);
}

/// The scan result names the app from the broker's own fingerprint (M4: the Leftovers title).
#[test]
fn a_scan_result_names_the_app() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();
    let prepare = prepared(&c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        prepare["result"]["programs"][0].get("uninstaller"),
        None,
        "{prepare}"
    );
    let scan = scan_session(&c, 3, &session, true);
    assert_eq!(scan["result"]["app_name"], BROKER_NAME, "{scan}");
    c.close();
    b.exit(SECS);
}

// ---------------------------------------------------------------------------------------------------
// M4-PROFILES: other users' programs and leftovers (docs/M4_PLAN.md F5, package 14)
// ---------------------------------------------------------------------------------------------------

/// Bob, a second user of the test machine (`SID2` of the test worlds).
const SID2: &str = "S-1-5-21-1000000000-2000000000-3000000000-1002";
/// Bob's own data folder of the broker app.
const BOB_DATA: &str = r"C:\Users\bob\AppData\Local\Purge Test App";

/// The app fixture with a second user, Bob, who is not logged on: his hive is a file holding a
/// per-user registration whose directory is the broker app's, and the app's settings key; his profile
/// holds the app's data folder.
fn two_user_fixture(hive_error: Option<purge_source::types::SourceError>) -> Fixture {
    let mut fx = app_fixture();
    fx.system_mut()
        .profiles
        .get_or_insert_with(Vec::new)
        .push(purge_source::types::ProfileInfo {
            sid: SID2.to_owned(),
            path: r"C:\Users\bob".to_owned(),
        });
    let mut bob = Fixture::new();
    let shared =
        format!(r"HKU\{SID2}\Software\Microsoft\Windows\CurrentVersion\Uninstall\BobShared");
    bob.set_value(&shared, "DisplayName", RegData::from_sz("Shared Tool"));
    bob.set_value(&shared, "InstallLocation", RegData::from_sz(BROKER_DIR));
    bob.set_value(
        &format!(r"HKU\{SID2}\Software\Purge Tests\{BROKER_NAME}"),
        "Cache",
        RegData::from_sz(BOB_DATA),
    );
    match hive_error {
        Some(error) => fx.set_profile_hive_error(SID2, error),
        None => fx.set_offline_profile_hive(SID2, bob),
    }
    fx.add_file(&format!(r"{BOB_DATA}\cache.dat"), 2048);
    fx
}

/// Uninstalls the broker app and scans its leftovers, with or without other users' rows.
fn scan_after_uninstall(b: &Broker, c: &crate::testkit::Client, other_profiles: bool) -> Value {
    let prepare = prepared(c, 2, &[broker_id()]);
    let session = prepare["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run = run_approved(b, c, 3, &session, true);
    assert_eq!(run["result"]["outcome"], "Success", "{run}");
    ask(
        c,
        4,
        "leftovers.scan",
        json!({ "session_id": session, "other_profiles": other_profiles }),
    )
}

/// Every row of the scan.
fn all_rows(c: &crate::testkit::Client, scan_id: &str) -> Vec<Value> {
    let page = ask(
        c,
        5,
        "scan.candidates",
        json!({ "scan_id": scan_id, "offset": 0, "limit": 500 }),
    );
    page["result"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("no rows in {page}"))
        .clone()
}

fn codes(row: &Value) -> Vec<String> {
    row["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["code"].as_str().unwrap().to_owned())
        .collect()
}

/// Whether `candidate` is the broker app's directory or lies in it.
fn in_broker_dir(candidate: &Candidate) -> bool {
    match &candidate.target {
        purge_model::Target::Path { path } => {
            let p = path.to_ascii_lowercase();
            let dir = BROKER_DIR.to_ascii_lowercase();
            p == dir || p.starts_with(&format!(r"{dir}\"))
        }
        _ => false,
    }
}

/// I11 (package 14 (a)): a directory another user's per-user install shares, while that user is not
/// logged on, is kept: nothing in it can be selected and nothing is ticked. Without Bob the same
/// directory is offered (the test has teeth). Without the flag there is no other user's row.
#[test]
fn another_users_install_keeps_a_shared_root_without_the_flag() {
    // Control: one user, the app's directory is offered.
    let mut alone = Broker::start(FixtureMachine::new(app_fixture()));
    let c = alone.client();
    let scan = scan_after_uninstall(&alone, &c, false);
    assert_eq!(scan["result"]["mode"], "post", "{scan}");
    let offered = alone
        .scan()
        .scan
        .doc()
        .items
        .iter()
        .filter(|candidate| in_broker_dir(candidate))
        .any(|candidate| {
            candidate
                .decision
                .as_ref()
                .is_some_and(|d| d.band != Band::Blocked)
        });
    assert!(offered, "the control offers the app's directory");
    let root_of = |scan: &crate::scan::Scan| {
        scan.fingerprint
            .roots
            .iter()
            .any(|r| r.path.eq_ignore_ascii_case(BROKER_DIR))
    };
    assert!(root_of(&alone.scan().scan), "the control harvests the root");
    c.close();
    alone.exit(SECS);

    let mut b = Broker::start(FixtureMachine::new(two_user_fixture(None)));
    let c = b.client();
    let scan = scan_after_uninstall(&b, &c, false);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let slot = b.scan();
    let doc = slot.scan.doc();
    let in_dir: Vec<&Candidate> = doc.items.iter().filter(|c| in_broker_dir(c)).collect();
    // The harvest refused the shared directory as a root (another user's install is in it), so
    // nothing offers it whole; whatever is found in it is kept.
    assert!(!root_of(&slot.scan), "{:?}", slot.scan.fingerprint.roots);
    for candidate in in_dir {
        let d = candidate.decision.as_ref().expect("decided");
        assert_eq!(
            (d.band, d.preselected),
            (Band::Blocked, false),
            "{:?}",
            candidate.target
        );
        assert!(
            candidate.blockers.iter().any(|blocker| matches!(
                blocker,
                purge_model::Blocker::InsideOtherApp { app }
                    | purge_model::Blocker::ContainsOtherApp { app }
                    | purge_model::Blocker::ReferencedByOtherApp { app }
                    if app == "Shared Tool (installed for bob)"
            )),
            "{:?}: {:?}",
            candidate.target,
            candidate.blockers
        );
    }
    let rows = all_rows(&c, &scan_id);
    assert!(
        rows.iter()
            .all(|row| !codes(row).iter().any(|code| code == "OtherProfile")),
        "{rows:?}"
    );
    assert!(
        !slot.scan.doc().items.iter().any(|candidate| candidate
            .blockers
            .iter()
            .any(|b| matches!(b, purge_model::Blocker::OtherProfile { .. }))),
        "no other user's row without the flag"
    );
    c.close();
    b.exit(SECS);
}

/// F5 and I7 (package 14 (b)): with the flag, Bob's folder and key of the app are rows marked
/// `OtherProfile` and `ReportOnly`, Blocked and never ticked; `plan.create` with one of their ids is
/// refused.
#[test]
fn other_users_rows_are_shown_and_never_planned() {
    // Carol is logged on: her hive is loaded, her folder is in her profile.
    const SID3: &str = "S-1-5-21-1000000000-2000000000-3000000000-1003";
    const CAROL_DATA: &str = r"C:\Users\carol\AppData\Roaming\Purge Test App";
    let mut fx = two_user_fixture(None);
    fx.system_mut()
        .profiles
        .get_or_insert_with(Vec::new)
        .push(purge_source::types::ProfileInfo {
            sid: SID3.to_owned(),
            path: r"C:\Users\carol".to_owned(),
        });
    fx.set_value(
        &format!(r"HKU\{SID3}\Software\Purge Tests\{BROKER_NAME}"),
        "Cache",
        RegData::from_sz(CAROL_DATA),
    );
    fx.add_file(&format!(r"{CAROL_DATA}\settings.json"), 100);
    let mut b = Broker::start(FixtureMachine::new(fx));
    let c = b.client();
    let scan = scan_after_uninstall(&b, &c, true);
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let rows = all_rows(&c, &scan_id);
    let theirs: Vec<&Value> = rows
        .iter()
        .filter(|row| codes(row).iter().any(|code| code == "OtherProfile"))
        .collect();
    let names: Vec<&str> = theirs
        .iter()
        .map(|row| row["display_name"].as_str().unwrap())
        .collect();
    for folder in [BOB_DATA, CAROL_DATA] {
        assert!(
            names.iter().any(|n| n.eq_ignore_ascii_case(folder)),
            "{folder}: {names:?} in {rows:?}"
        );
    }
    for row in &theirs {
        let codes = codes(row);
        assert!(codes.iter().any(|c| c == "ReportOnly"), "{row}");
        assert_eq!(
            codes.iter().filter(|c| *c == "OtherProfile").count(),
            1,
            "{row}"
        );
        assert_eq!(row["band"], "Blocked", "{row}");
        assert_eq!(row["preselected"], false, "{row}");
        let name = row["display_name"].as_str().unwrap().to_ascii_lowercase();
        assert!(
            name.starts_with(r"c:\users\bob\")
                || name.starts_with(r"c:\users\carol\")
                || name.starts_with(&format!(r"hku\{}\", SID2.to_ascii_lowercase()))
                || name.starts_with(&format!(r"hku\{}\", SID3.to_ascii_lowercase())),
            "{row}"
        );
        let id = row["candidate_id"].as_str().unwrap();
        let reply = create_selected(&c, 6, &scan_id, &[id]);
        assert_eq!(kind(&reply), "plan_refused", "{reply}");
        assert_eq!(refusal_ids(&reply), vec![id.to_owned()], "{reply}");
    }
    // The scan's own rows of the interactive user are not marked.
    assert!(
        rows.iter()
            .any(|row| !codes(row).iter().any(|c| c == "OtherProfile")),
        "{rows:?}"
    );
    c.close();
    b.exit(SECS);
}

/// A hive that cannot be read is a scan warning naming the user, and the scan goes on.
#[test]
fn an_unreadable_hive_is_a_warning_naming_the_user() {
    let mut b = Broker::start(FixtureMachine::new(two_user_fixture(Some(
        purge_source::types::SourceError::AccessDenied,
    ))));
    let c = b.client();
    let scan = scan_after_uninstall(&b, &c, true);
    let warnings = scan["result"]["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w["code"] == "inventory"
            && w["message"]
                .as_str()
                .is_some_and(|m| m.contains("user bob") && m.contains("could not be read"))),
        "{scan}"
    );
    // Bob's folder is still found and marked; his keys are not known.
    let scan_id = scan["result"]["scan_id"].as_str().unwrap().to_owned();
    let rows = all_rows(&c, &scan_id);
    assert!(
        rows.iter().any(|row| row["display_name"]
            .as_str()
            .is_some_and(|n| n.eq_ignore_ascii_case(BOB_DATA))),
        "{rows:?}"
    );
    assert!(
        rows.iter().all(|row| {
            let name = row["display_name"].as_str().unwrap().to_ascii_lowercase();
            !name.starts_with(r"c:\users\bob\") || codes(row).iter().any(|c| c == "OtherProfile")
        }),
        "{rows:?}"
    );
    c.close();
    b.exit(SECS);
}

const TRACE_DEVICE: &str = r"\Device\HarddiskVolume12";
const TRACE_FOLDER: &str = r"C:\Users\tester\AppData\Local\Temp\PurgeM5";
const TRACE_FILE: &str = r"C:\Users\tester\AppData\Local\Temp\PurgeM5\fresh.exe";

fn recorded_events(
    events: impl IntoIterator<Item = (u64, purge_trace::fixture::Ev)>,
    lost: u64,
) -> Vec<u8> {
    use purge_trace::record::{Header, RecordedStats, Writer};

    let header = Header::new(vec![(TRACE_DEVICE.into(), "C:".into())]);
    let mut writer = Writer::new(Vec::new(), &header).unwrap();
    for (time, event) in events {
        let mut raw = event.raw();
        raw.time = FileTime(time);
        writer.write(&raw).unwrap();
    }
    writer
        .finish(RecordedStats {
            events_lost: lost,
            buffers_lost: u64::from(lost != 0),
        })
        .unwrap()
}

fn kernel(path: &str) -> String {
    format!("{TRACE_DEVICE}{}", &path[2..])
}

fn broker_recording() -> Vec<u8> {
    use purge_trace::fixture as ev;
    recorded_events(
        [
            (4, ev::new_file(700, &kernel(r"C:\old-pid.exe"), false)),
            (
                12,
                ev::start(
                    100,
                    700,
                    11,
                    100,
                    &kernel(&format!(r"{BROKER_DIR}\unins000.exe")),
                ),
            ),
            (13, ev::new_file(700, &kernel(TRACE_FILE), false)),
            (
                14,
                ev::delete(700, 1, &kernel(&format!(r"{TRACE_FOLDER}\gone.bin"))),
            ),
            (
                15,
                ev::delete(700, 2, &kernel(&format!(r"{TRACE_FOLDER}\unknown.bin"))),
            ),
            (16, ev::stop(700, 11)),
        ],
        7,
    )
}

fn watched_run(
    b: &Broker,
    c: &crate::testkit::Client,
    id: u64,
    session: &str,
    watch: bool,
) -> Value {
    c.send_line(&request(
        id,
        "uninstall.run",
        &json!({ "session_id": session, "quiet": true, "restore_point": "off", "watch": watch }),
    ));
    assert!(b.consent.wait_open(SECS));
    b.consent.answer(Answer::Approved);
    reply_to(c, id)
}

fn session_at(prepared: &Value, at: usize) -> &str {
    prepared["result"]["programs"][at]["session_id"]
        .as_str()
        .unwrap()
}

#[test]
fn broker_watch_replays_the_retained_root_and_stores_loss_and_confirmed_removals() {
    let mut fixture = app_fixture();
    fixture.add_file(TRACE_FILE, 200);
    fixture.add_denied(&format!(r"{TRACE_FOLDER}\unknown.bin"));
    let tracer = ReplayTracer::new(broker_recording());
    let mut b = Broker::start_watched(FixtureMachine::new(fixture), tracer.clone());
    let c = b.client();
    let prep = prepared(&c, 2, &[broker_id()]);
    let session = session_at(&prep, 0);
    let reply = watched_run(&b, &c, 3, session, true);
    let fp = b.machine.stored(&broker_id()).unwrap();
    let trace = fp.valid_trace().unwrap();
    assert_eq!(trace.route, TraceRoute::Broker);
    assert_eq!(trace.state, TraceState::WatchedWithGaps);
    assert_eq!(trace.lost, 8);
    assert_eq!(trace.processes, 1);
    assert_eq!(trace.created.len(), 1);
    assert_eq!(trace.created[0].target.path(), TRACE_FILE);
    assert_eq!(trace.cleared.len(), 1);
    assert_eq!(trace.cleared[0].target.path(), TRACE_FOLDER);
    assert_eq!(
        trace.cleared[0].removed, 1,
        "an unknown child is not counted"
    );
    assert_eq!(reply["result"]["trace"], json!(trace.summary()));
    assert!(tracer.stopped.is_open());
    let scan = scan_session(&c, 4, session, false);
    assert_eq!(scan["result"]["mode"], "post", "{scan}");
    let slot = b.scan();
    let doc = slot.scan.doc();
    let item = doc
        .items
        .iter()
        .find(|item| {
            item.target
                == (purge_model::Target::Path {
                    path: TRACE_FILE.into(),
                })
        })
        .unwrap();
    let decision = item.decision.as_ref().unwrap();
    assert_eq!(decision.band, Band::Likely);
    assert!(!decision.preselected);
    assert_eq!(item.action, Action::Quarantine);
    assert_eq!(item.size_bytes, Some(200));
    assert_eq!(item.child_count, None);

    let folder = doc
        .items
        .iter()
        .find(|item| {
            item.target
                == (purge_model::Target::Path {
                    path: TRACE_FOLDER.into(),
                })
        })
        .unwrap();
    assert_eq!(folder.action, Action::RemoveDirIfEmpty);
    assert_eq!(folder.child_count, Some(1));

    let rows = all_rows(&c, scan["result"]["scan_id"].as_str().unwrap());
    let row_kind = |item: &Candidate| {
        &rows
            .iter()
            .find(|row| row["candidate_id"] == item.id.0)
            .unwrap()["kind"]
    };
    assert_eq!(row_kind(item), &json!(ItemKind::File));
    assert_eq!(row_kind(folder), &json!(ItemKind::Folder));
    c.close();
    b.exit(SECS);
}

#[test]
fn every_watch_fault_keeps_the_command_and_uninstall_result() {
    use std::sync::atomic::Ordering;
    let recording = broker_recording();
    let mut expected = None;
    for (watch, fault, reason) in [
        (false, ReplayFault::None, TraceReason::SettingOff),
        (true, ReplayFault::Refuse, TraceReason::StartRefused),
        (true, ReplayFault::StartPanic, TraceReason::Failed),
        (true, ReplayFault::StartTimeout, TraceReason::TimedOut),
        (true, ReplayFault::ConsumePanic, TraceReason::Failed),
        (true, ReplayFault::ConsumeTimeout, TraceReason::TimedOut),
        (true, ReplayFault::StopPanic, TraceReason::Failed),
        (true, ReplayFault::StopTimeout, TraceReason::TimedOut),
    ] {
        let tracer = ReplayTracer::new(recording.clone()).fault(fault);
        let mut b = Broker::start_watched(FixtureMachine::new(app_fixture()), tracer.clone());
        let c = b.client();
        let prep = prepared(&c, 2, &[broker_id()]);
        let program = &prep["result"]["programs"][0];
        let reply = watched_run(&b, &c, 3, session_at(&prep, 0), watch);
        tracer.release.open();
        let mut result = reply["result"]
            .as_object()
            .unwrap_or_else(|| panic!("{reply}"))
            .clone();
        let summary = result.remove("trace").unwrap();
        assert_eq!(
            summary,
            json!(purge_model::TraceSummary::not_watched(reason))
        );
        let prior = expected.get_or_insert(result.clone());
        assert_eq!(*prior, result);
        assert_eq!(
            b.machine.runs(),
            [program["quiet_command"].as_str().unwrap()]
        );
        assert_eq!(
            b.machine
                .stored(&broker_id())
                .unwrap()
                .valid_trace()
                .unwrap()
                .reason,
            Some(reason)
        );
        assert_eq!(tracer.starts.load(Ordering::Relaxed), u64::from(watch));
        c.close();
        b.exit(SECS);
    }
}

#[test]
fn medium_watch_uses_the_authenticated_ancestry_and_is_spent_by_observation() {
    use purge_trace::fixture as ev;
    let image = kernel(&format!(r"{MEDIUM_DIR}\unins000.exe"));
    let recording = recorded_events(
        [
            (12, ev::start(111, 800, 11, 111, &image)),
            (13, ev::new_file(800, &kernel(r"C:\foreign.exe"), false)),
            (14, ev::start(4500, 801, 14, 4500, &image)),
            (15, ev::new_file(801, &kernel(TRACE_FILE), false)),
        ],
        0,
    );
    // The engine already existed when watch started. Only 4500 descends from the checked peer.
    let mut tracer = ReplayTracer::new(recording);
    tracer.running = vec![(4500, expected().pid)];
    let machine = FixtureMachine::new(app_fixture());
    machine.scripted_verify(VerifyGone::new(true, true, true));
    let mut b = Broker::start_watched(machine, tracer.clone());
    let c = b.client();
    let prep = prepared(&c, 2, &[medium_id(), broker_id()]);
    let first = json!({ "session_id": session_at(&prep, 0) });
    let wrong = ask(
        &c,
        3,
        "uninstall.watch",
        json!({ "session_id": session_at(&prep, 1) }),
    );
    assert_eq!(kind(&wrong), "wrong_route");
    assert_eq!(
        ask(&c, 4, "uninstall.watch", first.clone())["result"]["state"],
        "watching"
    );
    assert!(
        ask(&c, 5, "uninstall.watch", first.clone())
            .get("error")
            .is_some()
    );

    let observed = ask(&c, 7, "uninstall.observed", first.clone());
    assert!(tracer.stopped.is_open());
    let fp = b.machine.stored(&medium_id()).unwrap();
    let doc = fp.valid_trace().unwrap();
    assert_eq!(doc.route.trust(), purge_model::SourceTrust::UserWritable);
    assert_eq!(doc.created.len(), 1);
    assert_eq!(doc.created[0].target.path(), TRACE_FILE);
    assert_eq!(observed["result"]["trace"], json!(doc.summary()));
    assert!(
        ask(&c, 8, "uninstall.watch", first.clone())
            .get("error")
            .is_some()
    );
    let again = ask(&c, 9, "uninstall.observed", first);
    assert_eq!(again["result"]["trace"], observed["result"]["trace"]);
    assert!(b.machine.runs().is_empty());
    c.close();
    b.exit(SECS);
}

#[test]
fn a_new_medium_session_aborts_the_abandoned_watch_and_can_start() {
    let tracer = ReplayTracer::new(broker_recording());
    let mut b = Broker::start_watched(FixtureMachine::new(app_fixture()), tracer.clone());
    let c = b.client();
    let prep = prepared(&c, 2, &[medium_id(), medium_id()]);
    let first = json!({ "session_id": session_at(&prep, 0) });
    let second = json!({ "session_id": session_at(&prep, 1) });
    assert_eq!(
        ask(&c, 3, "uninstall.watch", first.clone())["result"]["state"],
        "watching"
    );
    assert_eq!(
        ask(&c, 4, "uninstall.watch", second.clone())["result"]["state"],
        "watching"
    );
    assert!(tracer.stopped.is_open());
    assert_eq!(tracer.starts.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert_eq!(
        ask(&c, 5, "uninstall.observed", first)["result"]["trace"]["reason"],
        "failed"
    );
    assert_eq!(
        ask(&c, 6, "uninstall.observed", second)["result"]["trace"]["reason"],
        "root_not_found"
    );
    c.close();
    b.exit(SECS);
}

#[test]
fn a_failed_medium_run_stops_its_watch_and_an_unrequested_watch_has_no_summary() {
    let tracer = ReplayTracer::new(broker_recording());
    let mut b = Broker::start_watched(FixtureMachine::new(app_fixture()), tracer.clone());
    let c = b.client();
    let prep = prepared(&c, 2, &[medium_id(), medium_id()]);
    let first = session_at(&prep, 0);
    let second = session_at(&prep, 1);
    assert_eq!(
        ask(&c, 3, "uninstall.watch", json!({ "session_id": first }))["result"]["state"],
        "watching"
    );
    let observed = ask(
        &c,
        4,
        "uninstall.observed",
        json!({ "session_id": first, "outcome": "Failed" }),
    );
    assert_eq!(
        observed["result"]["trace"]["reason"], "root_not_found",
        "{observed}"
    );
    assert!(tracer.stopped.is_open());
    let scan = scan_session(&c, 5, first, false);
    assert_eq!(scan["result"]["mode"], "forced");
    let unwatched = ask(&c, 6, "uninstall.observed", json!({ "session_id": second }));
    assert!(unwatched["result"].is_object());
    assert!(unwatched["result"].get("trace").is_none());
    assert!(b.machine.stored(&medium_id()).unwrap().trace.is_none());
    c.close();
    b.exit(SECS);
}

#[test]
fn closing_the_checked_pipe_stops_the_unobserved_medium_watch() {
    let tracer = ReplayTracer::new(broker_recording());
    let mut b = Broker::start_watched(FixtureMachine::new(app_fixture()), tracer.clone());
    let c = b.client();
    let prep = prepared(&c, 2, &[medium_id()]);
    let reply = ask(
        &c,
        3,
        "uninstall.watch",
        json!({ "session_id": session_at(&prep, 0) }),
    );
    assert_eq!(reply["result"]["state"], "watching", "{reply}");
    c.close();
    assert!(tracer.stopped.wait(SECS));
    assert_eq!(b.exit(SECS).reason, ExitReason::PipeLost);
    assert!(b.machine.stored(&medium_id()).unwrap().trace.is_none());
}

#[test]
fn sweep_uses_the_marker_even_when_listing_is_incomplete_and_skips_refused_names() {
    use purge_win::etw::{EtwError, session_name};

    let persisted = session_name(1);
    let stale = session_name(2);
    let refused = session_name(3);
    let calls = Mutex::new(Vec::new());
    crate::trace::sweep(
        Some(&persisted),
        || {
            Err(EtwError::ListIncomplete(vec![
                "unrelated".into(),
                "PurgeTrace-wrong".into(),
                stale.clone(),
                refused.clone(),
            ]))
        },
        |name| {
            calls.lock().unwrap().push(name.to_owned());
            if name == refused {
                Err(EtwError::InvalidName(name.into()))
            } else {
                Ok(())
            }
        },
    )
    .unwrap();
    assert_eq!(*calls.lock().unwrap(), [persisted, stale, refused]);
}

#[test]
fn stop_wait_ends_broker_arp_grace_early_and_reports_pending_reboot() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();

    // Outside a grace wait, uninstall.stop_wait is a harmless no-op returning stopped: false.
    let idle = ask(&c, 2, "uninstall.stop_wait", json!({}));
    assert_eq!(idle["result"]["stopped"], false, "{idle}");

    let prep = prepared(&c, 3, &[broker_id()]);
    let session = prep["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    b.machine.script(ScriptedRun {
        outcome: RunOutcome::Success,
        exit_code: Some(0),
        verify: VerifyGone::new(false, true, true),
        wait_for_stop_grace: true,
        panic_in_grace: false,
        pending_reboot: true,
    });
    // Start uninstall.run (id 4).
    c.send_line(&request(
        4,
        "uninstall.run",
        &json!({ "session_id": session, "quiet": false, "restore_point": "high_risk" }),
    ));
    assert!(b.consent.wait_open(SECS), "the dialog did not open");
    b.consent.answer(Answer::Approved);

    // Wait for the grace-started progress line.
    let mut saw_grace_start = false;
    for _ in 0..32 {
        let msg = c.recv(SECS).expect("progress during run");
        if msg["method"] == "uninstall.progress" && msg["params"]["grace_wait_secs"] == 180 {
            saw_grace_start = true;
            break;
        }
    }
    assert!(saw_grace_start, "expected grace_wait_secs=180 progress");

    // Send uninstall.stop_wait (id 5) concurrently while uninstall.run (id 4) is still running.
    c.send_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "uninstall.stop_wait",
            "params": {}
        })
        .to_string(),
    );

    let mut stop_reply = None;
    let mut run_reply = None;
    let mut saw_grace_end = false;
    for _ in 0..32 {
        let msg = c.recv(SECS).expect("stop_wait / run reply");
        if msg["id"] == 5 {
            stop_reply = Some(msg);
        } else if msg["id"] == 4 {
            run_reply = Some(msg);
        } else if msg["method"] == "uninstall.progress" && msg["params"]["grace_wait_secs"] == 0 {
            saw_grace_end = true;
        }
        if stop_reply.is_some() && run_reply.is_some() {
            break;
        }
    }
    let stop_reply = stop_reply.expect("uninstall.stop_wait reply");
    assert_eq!(stop_reply["result"]["stopped"], true, "{stop_reply}");
    assert!(saw_grace_end, "expected grace_wait_secs=0 progress");
    let run_reply = run_reply.expect("uninstall.run reply");
    assert_eq!(run_reply["result"]["outcome"], "Success", "{run_reply}");
    assert_eq!(
        run_reply["result"]["verify_gone"]["arp_gone"], false,
        "{run_reply}"
    );
    assert_eq!(run_reply["result"]["pending_reboot"], true, "{run_reply}");

    c.close();
    b.exit(SECS);
}

/// H3: a panic inside `run_uninstall` while in grace unwinds the RAII `GraceRunGuard`, so
/// subsequent `uninstall.stop_wait` calls answer `stopped: false` (never stuck `true`).
#[test]
fn h3_panic_during_grace_clears_in_grace_via_raii() {
    let mut b = Broker::start(FixtureMachine::new(app_fixture()));
    let c = b.client();

    let prep = prepared(&c, 2, &[broker_id()]);
    let session = prep["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    b.machine.script(ScriptedRun {
        outcome: RunOutcome::Success,
        exit_code: Some(0),
        verify: VerifyGone::new(false, true, true),
        wait_for_stop_grace: true,
        panic_in_grace: true,
        pending_reboot: false,
    });
    let reply = run_approved(&b, &c, 3, &session, false);
    assert_eq!(kind(&reply), "runtime", "{reply}");

    // RAII guard dropped on unwind -> stop_wait sees in_grace == false (failed on 2e7f11fc).
    let after_panic = ask(&c, 4, "uninstall.stop_wait", json!({}));
    assert_eq!(
        after_panic["result"]["stopped"], false,
        "in_grace must be cleared on panic: {after_panic}"
    );

    c.close();
    b.exit(SECS);
}
