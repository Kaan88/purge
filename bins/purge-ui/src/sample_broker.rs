//! The sample broker (UI-FLOW): a made-up administrator part for `--sample`, so the uninstall flow
//! can be walked end to end with nothing elevated and nothing changed on the PC. It answers the
//! pipe calls the Uninstall and Leftovers pages send with the wire fixtures of `purge-rpc`
//! (`crates/purge-rpc/fixtures`), made to name the program being uninstalled, and it plays the
//! broker's security prompt as a `consent.shown` and a short wait.
//!
//! M4-RPC added the answers of the M4 wire contract (docs/M4_PLAN.md §3.1), so the UI packages can
//! be built on `--sample` before the engine side is merged: `leftovers.scan {path}` (refused in the
//! broker's words for a Windows folder, a folder of an installed sample program and one inside
//! Documents; otherwise a forced scan with nothing ticked), `fingerprints.refresh` with one
//! `refresh.progress` per program, and `fingerprints.state`.
//!
//! M4-FORCE-UI made it answer a forced removal of a listed program (docs/M4_PLAN.md F1) as the
//! broker will: `uninstall.prepare` of an entry whose details register no uninstall command says
//! `no_command` with an empty command (its `uninstall.run` is refused, "nothing to run"), and a
//! session whose uninstaller never ran scans `forced` whatever the client asks, with nothing Safe
//! and nothing ticked.
//!
//! M4-EXT-UI made its recording play like M4-PREHARVEST's (docs/M4_PLAN.md F3): `fingerprints.refresh`
//! records, one `refresh.progress` "Recording i of n: <name>" each and slowly enough to be seen and
//! cancelled, every program not recorded by a run of this session; a `$/cancel` stops it between two
//! programs with what was recorded kept; the unnamed sample entry cannot be recorded and is listed
//! as failed with its reason. `fingerprints.state` counts the records (most sample programs start
//! with one, [`purge_client::sample::sample_has_record`]) with the time of the last run. A removed
//! program with a record is found by `leftovers.stored`, and its scan (`leftovers.scan
//! {program_id}`) is `external`: only its install folder stays Safe and ticked.
//!
//! M5-UI made it watch (docs/M5_PLAN.md §1): `uninstall.run` and `uninstall.observed` carry a
//! `trace` summary, `uninstall.watch` starts a watch for the medium route's sample
//! ([`purge_client::sample::MEDIUM_SAMPLE`], a per-user NSIS install), and a watched run of an NSIS
//! sample leaves what the watch saw among its leftovers, with the policy's evidence lines (the
//! uninstaller's copy of itself in Temp, a folder it emptied). The medium sample is watched in
//! full; [`GAPS_SAMPLE`]'s watch had gaps. With the Settings switch off nothing is watched.
//!
//! It is never used with the real engine: [`crate::link::BrokerHub`] makes one only for the
//! sample source, in place of the launch (so no Windows prompt either).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use purge_client::{Answer, Broker, CallId, ClientError, ClientEvent, RpcError, Sink};
use purge_model::ProgramId;
use purge_model::{TraceReason, TraceState, TraceSummary};
use purge_rpc::EngineHello;
use purge_rpc::assist::{AnnotateResult, DropWhy, Dropped, ProbeOutcome, ProbesResult};
use purge_rpc::error::ErrorData;
use purge_rpc::methods::{
    CandidateRow, LeftoversScanParams, NonEmpty, PathRefusal, PipeCall, PlanCreateParams, ScanId,
    StoredResult, WatchResult, WatchState,
};
use purge_rpc::table::CallSet;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// A made-up candidate: band, kind, category, path, size and whether it starts ticked.
type Row<'a> = (&'a str, &'a str, &'a str, &'a str, Option<u64>, bool);

/// Whether a Firefox was said to be running already in this run.
static FIREFOX_SEEN: AtomicBool = AtomicBool::new(false);

/// The walk's switch (`script_steps`): the held file's plan names eight holders, some that stay
/// open with a long reason, so the holder choice is taller than a compact window.
pub static MANY_HOLDERS: AtomicBool = AtomicBool::new(false);

/// Decline the next move's consent in the scripted walk.
pub static DECLINE_NEXT_MOVE: AtomicBool = AtomicBool::new(false);

/// A receipt that overflows at both scripted window sizes.
pub static LONG_MOVE_RECEIPT: AtomicBool = AtomicBool::new(false);

/// The keyboard-and-scrollbar walk keeps both inspectors scrollable.
pub static LONG_EXPLANATION: AtomicBool = AtomicBool::new(false);

/// The walk's switch (`script_steps`): the next `uninstall.run` enters the post-exit ARP grace
/// wait and waits until `uninstall.stop_wait` arrives (or a short safety timeout elapses).
pub static WAIT_ARP_GRACE: AtomicBool = AtomicBool::new(false);

/// Paired with [`WAIT_ARP_GRACE`]: marks the ARP-stayed run as finishing removal after a restart.
pub static WAIT_ARP_REBOOT: AtomicBool = AtomicBool::new(false);

/// The fixture of `stem`, as a JSON value (they are part of the build; a broken one is a test
/// failure, see the tests below).
fn fixture(stem: &str) -> Value {
    let text = match stem {
        "hello" => include_str!("../../../crates/purge-rpc/fixtures/pipe.engine.hello.result.json"),
        "prepare" => {
            include_str!("../../../crates/purge-rpc/fixtures/pipe.uninstall.prepare.result.json")
        }
        "run" => include_str!("../../../crates/purge-rpc/fixtures/pipe.uninstall.run.result.json"),
        "observed" => {
            include_str!("../../../crates/purge-rpc/fixtures/pipe.uninstall.observed.result.json")
        }
        "scan" => {
            include_str!("../../../crates/purge-rpc/fixtures/pipe.leftovers.scan.result.json")
        }
        "plan" => include_str!("../../../crates/purge-rpc/fixtures/pipe.plan.create.result.json"),
        "exec" => include_str!("../../../crates/purge-rpc/fixtures/pipe.plan.execute.result.json"),
        "refresh" => {
            include_str!("../../../crates/purge-rpc/fixtures/pipe.fingerprints.refresh.result.json")
        }
        "state" => {
            include_str!("../../../crates/purge-rpc/fixtures/pipe.fingerprints.state.result.json")
        }
        _ => "null",
    };
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn decode<T: DeserializeOwned>(v: Value) -> Result<T, ClientError> {
    serde_json::from_value(v).map_err(|e| ClientError::BadReply(format!("sample broker: {e}")))
}

/// What the sample knows of a program: its name and where it is installed.
#[derive(Debug, Clone, Default)]
pub struct SampleProgram {
    pub name: String,
    pub location: String,
    pub uninstall: String,
    pub quiet: bool,
    /// Its entry registers no uninstall command (`uninstall` is then empty too).
    pub no_command: bool,
    /// Its install folder as the sample's inventory has it (`location` is the window's, empty
    /// for the sample's rows): a folder to force remove that is or lies in it is refused.
    pub root: String,
}

/// How long each answer takes, so the steps can be seen (and the rig's waits find them).
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    /// A plain call.
    pub step: Duration,
    /// The security prompt that "shows" before a consent call runs.
    pub prompt: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Pace {
            step: Duration::from_millis(900),
            prompt: Duration::from_millis(2500),
        }
    }
}

/// Why the sample's session ended, when Purge closed it.
const CLOSED: &str = "The sample administrator part was closed.";

struct State {
    live: bool,
    cancelled: HashSet<CallId>,
    /// The program of the last prepare: the scan's items are made from it.
    program: SampleProgram,
    program_id: Option<ProgramId>,
    /// The candidates the last scan made, by id.
    items: Vec<Value>,
    agent_rev: u32,
    /// How many items the last plan holds.
    planned: usize,
    /// Whether this plan selected the sample's held leftover.
    planned_holder: bool,
    /// The sample's programs with a made-up record (`fingerprints.state`, M4 F3).
    recorded: HashSet<ProgramId>,
    /// The programs a refresh of this session recorded: the next refresh finds them unchanged.
    current: HashSet<ProgramId>,
    /// When the last refresh ran, for `fingerprints.state`'s `last`.
    last: Option<purge_model::FileTime>,
    /// Whether the uninstaller of the last prepared session ran (`uninstall.run` or
    /// `uninstall.observed`): a session that never ran scans `forced`, as the broker does.
    ran: bool,
    /// M5-UI: whether the run of the last prepared session was watched.
    watched: bool,
    /// M5-UI: the evidence lines of the leftovers the watch found, by candidate id.
    traced: HashMap<String, Vec<String>>,
    /// Post-exit ARP grace wait state for `uninstall.stop_wait` in the sample walk (generation-
    /// tagged under `state`'s lock: `(generation, active_run, in_grace, stop_requested_for)`).
    grace_gen: u64,
    grace_active: Option<u64>,
    in_grace: bool,
    stop_grace_for: Option<u64>,
}

/// M5-UI: the sample whose watch had gaps (Windows dropped events), a machine-wide NSIS install.
const GAPS_SAMPLE: &str = "VLC media player";
/// The Firefox sample has one held plain file below its protected installation directory.
pub(crate) const HELD_SAMPLE_ITEM: &str = "c-5a5a000000000001";
/// Display name of that sample's holder.
pub(crate) const SAMPLE_HOLDER: &str = "Firefox Update Service";

fn sample_locker() -> Value {
    json!({"pid": 4242, "name": SAMPLE_HOLDER, "service": "SampleFirefoxUpdate"})
}

/// M5-UI: how the watch of `program`'s run went, as the broker sums it up.
fn sample_trace(program: &str, watched: bool) -> TraceSummary {
    let summary = |state, lost, processes, changes| TraceSummary {
        state,
        reason: None,
        lost,
        processes,
        changes,
        foreign_children: 0,
    };
    if !watched {
        TraceSummary::not_watched(TraceReason::SettingOff)
    } else if program == GAPS_SAMPLE {
        summary(TraceState::WatchedWithGaps, 37, 1, 12)
    } else if program == purge_client::sample::MEDIUM_SAMPLE {
        summary(TraceState::Watched, 0, 2, 46)
    } else {
        summary(TraceState::Watched, 0, 3, 214)
    }
}

/// M5-UI: whether a watched run of `program` leaves what the watch saw among its leftovers (the
/// NSIS samples whose watch the walk follows).
fn leaves_traces(program: &str) -> bool {
    program == GAPS_SAMPLE || program == purge_client::sample::MEDIUM_SAMPLE
}

/// One step of a sample call's progress: the phase text and, for a call over several programs,
/// the program it is at, and whether that program is recorded once its step has passed (M4 F3).
struct Phase {
    text: String,
    program: Option<ProgramId>,
    records: bool,
}

impl From<&'static str> for Phase {
    fn from(text: &'static str) -> Self {
        Phase {
            text: text.to_owned(),
            program: None,
            records: false,
        }
    }
}

/// Why the sample cannot record a program, as the broker words it (M4 F3): the unnamed entry.
fn sample_refresh_failure(name: &str) -> Option<&'static str> {
    name.starts_with("{E7F8")
        .then_some("It could not be read: its registry entry changed while Purge read it.")
}

/// How many programs the sample's shared reference walk holds: a refresh over more passes the cap
/// and warns as the broker does (M4-PREHARVEST-R2, `RefreshResult::warnings` with code
/// `refresh_run`), so the records card shows a run's warnings on `--sample`.
const SAMPLE_WALK_PROGRAMS: usize = 3;

/// The broker's warning when the shared reference walk passed its memory cap (`purge-engine`'s
/// `harvest_many`).
const SAMPLE_WALK_WARNING: &str =
    "harvest: the shared reference walk passed its memory cap; each program was walked on its own";

/// Now, as a `FILETIME`.
fn file_time_now() -> purge_model::FileTime {
    const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() / 100);
    purge_model::FileTime(UNIX_EPOCH_TICKS.saturating_add(u64::try_from(since).unwrap_or(0)))
}

fn phases(texts: &[&'static str]) -> Vec<Phase> {
    texts.iter().map(|&t| Phase::from(t)).collect()
}

/// Whether the sample broker refuses a folder to force remove, and why, in the broker's words
/// (docs/M4_PLAN.md F2). A stand-in for the broker's own checks, so the dialog's refusal can be
/// walked on `--sample`; it decides nothing for the real broker.
fn sample_refusal<'a>(
    path: &str,
    programs: impl IntoIterator<Item = &'a SampleProgram>,
) -> Option<(String, PathRefusal)> {
    let lower = path.trim_end_matches('\\').to_ascii_lowercase();
    let within = |root: &str| {
        let root = root.trim_end_matches('\\').to_ascii_lowercase();
        !root.is_empty()
            && (lower == root
                || lower.starts_with(&format!("{root}\\"))
                || root.starts_with(&format!("{lower}\\")))
    };
    if lower.len() <= 2 || within(r"C:\Windows") {
        return Some(("This is a Windows folder.".into(), PathRefusal::DenyListed));
    }
    if lower.contains(r"\documents") {
        return Some((
            "A folder inside Documents cannot be force removed.".into(),
            PathRefusal::KnownFolder,
        ));
    }
    programs
        .into_iter()
        .find(|p| within(&p.location) || within(&p.root))
        .map(|p| {
            (
                format!(
                    "This folder belongs to {}, which is installed. Use Uninstall.",
                    p.name
                ),
                PathRefusal::OtherApp {
                    name: p.name.clone(),
                },
            )
        })
}

/// A `runtime` error of the sample broker, as the real client reports one.
fn runtime(message: &str, refused: Option<PathRefusal>) -> ClientError {
    ClientError::Rpc(RpcError {
        code: purge_rpc::error::SERVER_ERROR,
        kind: Some("runtime".into()),
        message: message.to_owned(),
        data: Some(ErrorData::Runtime {
            message: message.to_owned(),
            refused,
            level: None,
        }),
    })
}

/// The made-up broker session.
pub struct SampleBroker {
    sink: Sink,
    hello: EngineHello,
    programs: HashMap<ProgramId, SampleProgram>,
    pace: Pace,
    state: Arc<Mutex<State>>,
    session: u64,
}

impl fmt::Debug for SampleBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SampleBroker")
    }
}

impl SampleBroker {
    /// A session that answers through `sink`, knowing these programs.
    pub fn new(sink: Sink, programs: HashMap<ProgramId, SampleProgram>, pace: Pace) -> Self {
        // The fixture is part of the build and checked by a test below.
        let hello = serde_json::from_value(fixture("hello"))
            .unwrap_or_else(|e| panic!("the sample broker's hello fixture does not parse: {e}"));
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1 << 40);
        // Most of the sample's programs start recorded, so the state line reads like a real one.
        let recorded = programs
            .keys()
            .filter(|id| purge_client::sample::sample_has_record(id))
            .cloned()
            .collect();
        SampleBroker {
            sink,
            hello,
            programs,
            pace,
            state: Arc::new(Mutex::new(State {
                live: true,
                cancelled: HashSet::new(),
                program: SampleProgram::default(),
                program_id: None,
                items: Vec::new(),
                agent_rev: 0,
                planned: 0,
                planned_holder: false,
                recorded,
                current: HashSet::new(),
                last: None,
                ran: false,
                watched: false,
                traced: HashMap::new(),
                grace_gen: 0,
                grace_active: None,
                in_grace: false,
                stop_grace_for: None,
            })),
            session: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The answer of `request`, and whether it waits for the security prompt first.
    fn answer(&self, request: &PipeCall) -> (bool, Vec<Phase>, Result<Answer, ClientError>) {
        match request {
            PipeCall::EngineHello(_) => {
                (false, vec![], Ok(Answer::BrokerHello(self.hello.clone())))
            }
            PipeCall::UninstallPrepare(p) => {
                let id = p.program_ids.as_slice()[0].clone();
                let mut program = self.programs.get(&id).cloned().unwrap_or_default();
                if program.uninstall.is_empty() && !program.no_command {
                    // The sample list names no command for some: one in the program's folder,
                    // with the quiet switch most uninstallers of that shape take.
                    let folder = if program.location.is_empty() {
                        format!(r"C:\Program Files\{}", program.name)
                    } else {
                        program.location.trim_end_matches('\\').to_owned()
                    };
                    program.uninstall = format!(r#""{folder}\uninstall\helper.exe""#);
                    program.quiet = true;
                }
                let mut v = fixture("prepare");
                let item = &mut v["programs"][0];
                item["program_id"] = json!(id);
                item["command"] = json!(program.uninstall);
                item["quiet_command"] = if program.quiet {
                    json!(format!("{} /S", program.uninstall))
                } else {
                    Value::Null
                };
                item["signer"] = json!(format!("{} (sample)", program.name));
                item["co_products"] = json!([]);
                item["warnings"] = json!([]);
                if program.no_command {
                    // M4 F1: recorded for a forced removal only.
                    item["command"] = json!("");
                    item["quiet_command"] = Value::Null;
                    item["signer"] = Value::Null;
                    item["uninstaller"] = json!("no_command");
                }
                // The first Firefox of the run is still open, so the confirmation's "Check
                // again" can be seen; once checked again it is closed.
                if program.name.contains("Firefox") && !FIREFOX_SEEN.swap(true, Ordering::Relaxed) {
                    item["running"] = json!([{ "pid": 4242, "name": "firefox.exe" }]);
                }
                // M5-UI: the medium sample runs at the user's level.
                if purge_client::sample::sample_medium(&id) {
                    item["route"] = json!("medium");
                }
                {
                    let mut s = self.lock();
                    s.program = program;
                    s.program_id = Some(id);
                    s.ran = false;
                    s.watched = false;
                }
                (
                    false,
                    phases(&["harvest", "fingerprint"]),
                    decode(v).map(Answer::Prepare),
                )
            }
            PipeCall::UninstallRun(_) | PipeCall::UninstallObserved(_)
                if self.lock().program.no_command =>
            {
                (false, vec![], Err(runtime("nothing to run", None)))
            }
            PipeCall::UninstallRun(p) => {
                let name = {
                    let mut s = self.lock();
                    s.ran = true;
                    s.watched = p.watch;
                    s.program.name.clone()
                };
                let mut v = fixture("run");
                v["trace"] = json!(sample_trace(&name, p.watch));
                let run_line = if p.quiet {
                    "Running its quiet uninstaller"
                } else {
                    "Running its uninstaller"
                };
                let steps: &[&'static str] = if p.watch {
                    &[
                        purge_rpc::methods::Progress::PHASE_WATCHING,
                        run_line,
                        "Checking that it is gone",
                    ]
                } else {
                    &[run_line, "Checking that it is gone"]
                };
                (true, phases(steps), decode(v).map(Answer::Run))
            }
            PipeCall::UninstallStopWait(_) => {
                let mut s = self.lock();
                let stopped = if let Some(generation) = s.grace_active
                    && s.in_grace
                {
                    s.stop_grace_for = Some(generation);
                    true
                } else {
                    false
                };
                drop(s);
                (
                    false,
                    vec![],
                    Ok(Answer::StopWait(purge_rpc::methods::StopWaitResult {
                        stopped,
                    })),
                )
            }
            // M5-UI: the medium route's watch starts; it ends with `uninstall.observed`.
            PipeCall::UninstallWatch(_) => {
                self.lock().watched = true;
                let started = WatchResult {
                    state: WatchState::Watching,
                    reason: None,
                };
                (false, vec![], Ok(Answer::Watch(started)))
            }
            PipeCall::UninstallObserved(_) => {
                let (name, watched) = {
                    let mut s = self.lock();
                    s.ran = true;
                    (s.program.name.clone(), s.watched)
                };
                // A run nobody asked to watch has no summary.
                let mut v = fixture("observed");
                v["trace"] = if watched {
                    json!(sample_trace(&name, true))
                } else {
                    Value::Null
                };
                (false, vec![], decode(v).map(Answer::Observed))
            }
            PipeCall::LeftoversScan(LeftoversScanParams::Path(p)) => {
                self.scan_folder(p.path.as_str())
            }
            PipeCall::LeftoversStored(p) => {
                let s = self.lock();
                let stored = p
                    .program_ids
                    .as_slice()
                    .iter()
                    .filter(|id| {
                        s.recorded.contains(*id) || purge_client::sample::sample_has_record(id)
                    })
                    .cloned()
                    .collect();
                (false, vec![], Ok(Answer::Stored(StoredResult { stored })))
            }
            PipeCall::LeftoversScan(LeftoversScanParams::Stored(p)) => {
                self.scan_stored(&p.program_id)
            }
            PipeCall::LeftoversScan(p) => {
                // The broker scans `forced` unless its own uninstaller ran (M4 F1: a forced
                // removal's session never ran); the client can only lower the mode.
                let ran = self.lock().ran;
                let forced = match p {
                    LeftoversScanParams::Session(s) => s.forced || !ran,
                    _ => false,
                };
                let mut items = self.items();
                items.extend(self.traced_items());
                if forced {
                    // The forced mode: nothing Safe, nothing ticked.
                    for i in &mut items {
                        i["preselected"] = json!(false);
                        if i["band"] == "Safe" {
                            i["band"] = json!("Likely");
                        }
                    }
                }
                let count = |band: &str| items.iter().filter(|i| i["band"] == band).count();
                let mut v = fixture("scan");
                v["mode"] = json!(if forced { "forced" } else { "post" });
                v["counts"] = json!({
                    "safe": count("Safe"), "likely": count("Likely"), "weak": count("Weak"),
                    "blocked": count("Blocked"),
                    "preselected": items.iter().filter(|i| i["preselected"] == true).count(),
                });
                let (name, program_id) = {
                    let s = self.lock();
                    (s.program.name.clone(), s.program_id.clone())
                };
                v["app_name"] = json!(name);
                v["program_id"] = json!(program_id);
                self.set_scan(items);
                (
                    false,
                    phases(&["Comparing with the recording", "Checking the registry"]),
                    decode(v).map(Answer::Scan),
                )
            }
            PipeCall::ScanCandidates(p) => {
                let items = self.lock().items.clone();
                let from = (p.offset as usize).min(items.len());
                let page: Vec<Value> = items[from..].to_vec();
                let v = json!({"total": items.len(), "offset": p.offset, "items": page});
                (false, vec![], decode(v).map(Answer::Candidates))
            }
            PipeCall::AgentView(_)
            | PipeCall::AgentAnnotate(_)
            | PipeCall::AgentProbesSubmit(_) => (false, vec![], self.agent_answer(request)),
            PipeCall::CandidateExplain(p) => {
                if LONG_EXPLANATION.load(Ordering::Relaxed) {
                    let v = json!({
                        "candidate_id": p.candidate_id,
                        "evidence": (0..60).map(|n| format!("Sample evidence {n}")).collect::<Vec<_>>(),
                        "blockers": [],
                    });
                    return (false, vec![], decode(v).map(Answer::Explanation));
                }
                let traced = self.lock().traced.get(&p.candidate_id.to_string()).cloned();
                if let Some(lines) = traced {
                    let v = json!({
                        "candidate_id": p.candidate_id,
                        "evidence": lines,
                        "blockers": [],
                    });
                    return (false, vec![], decode(v).map(Answer::Explanation));
                }
                let name = self.lock().program.name.clone();
                let v = json!({
                    "candidate_id": p.candidate_id,
                    "evidence": [
                        format!("Recorded under {name}'s install folder before the uninstall."),
                        "Still there after its own uninstaller ran.",
                    ],
                    "blockers": [],
                });
                (false, vec![], decode(v).map(Answer::Explanation))
            }
            PipeCall::PlanCreate(p) => {
                let (n, selects_holder) = match p {
                    PlanCreateParams::Selected(s) => (
                        s.selected.as_slice().len(),
                        s.selected
                            .as_slice()
                            .iter()
                            .any(|id| id.to_string() == HELD_SAMPLE_ITEM),
                    ),
                    PlanCreateParams::Preselected(_) => (0, false),
                };
                let mut state = self.lock();
                state.planned = n;
                state.planned_holder = selects_holder && state.program.name.contains("Firefox");
                let mut v = fixture("plan");
                if state.planned_holder {
                    let mut lockers = vec![json!({ "locker": sample_locker() })];
                    if MANY_HOLDERS.load(Ordering::Relaxed) {
                        for k in 1..8u32 {
                            let mut offer = json!({ "locker": {
                                "pid": 5000 + k,
                                "name": format!("Sample Helper Process Number {k} With A Long Name"),
                                "service": null,
                            }});
                            if k % 2 == 0 {
                                offer["refusal"] = json!(
                                    "Windows needs it running, and closing it could end your session or lose unsaved work in other programs"
                                );
                            }
                            lockers.push(offer);
                        }
                    }
                    v["lockers"] = json!(lockers);
                }
                v["attention"] = json!([]);
                v["counts"] = json!({"items": n, "preselected": n, "ticked": 0});
                (false, vec![], decode(v).map(Answer::Plan))
            }
            PipeCall::PlanExecute(p) => {
                if DECLINE_NEXT_MOVE.swap(false, Ordering::Relaxed) {
                    return (
                        true,
                        vec![],
                        Err(ClientError::Rpc(RpcError {
                            code: purge_rpc::error::SERVER_ERROR,
                            kind: Some("consent_declined".into()),
                            message: "Move declined".into(),
                            data: Some(ErrorData::ConsentDeclined),
                        })),
                    );
                }
                let mut v = fixture("exec");
                let state = self.lock();
                let n = state.planned.max(1);
                let pending = usize::from(state.planned_holder && !p.close_lockers);
                let done = n - pending;
                v["counts"] = json!({"done": done, "failed": 0, "held_retry": 0, "pending_reboot": pending,
                    "skipped": 0, "vanished": 0});
                v["held"] = json!([]);
                v["outcome"] = json!(if pending > 0 { "partial" } else { "complete" });
                if state.planned_holder && p.close_lockers {
                    v["locker_actions"] = json!([{"locker": sample_locker(), "start_time": 1,
                        "ts_session": 0, "disposition": {"kind": "graceful"}}]);
                }
                if LONG_MOVE_RECEIPT.swap(false, Ordering::Relaxed) {
                    v["locker_actions"] = json!(
                        (0..24)
                            .map(|n| json!({
                                "locker": sample_locker(),
                                "start_time": n + 1,
                                "ts_session": 0,
                                "disposition": {"kind": "graceful"},
                            }))
                            .collect::<Vec<_>>()
                    );
                }
                v["delete_after"] = if p.delete_after {
                    json!({"kept": 0, "outcome": "complete", "purged": n})
                } else {
                    Value::Null
                };
                (
                    true,
                    phases(&["Moving to quarantine"]),
                    decode(v).map(Answer::Exec),
                )
            }
            PipeCall::UndoRun(_) => {
                let v = json!({"outcome": "complete", "conflicts": [], "alerts": []});
                (true, phases(&["Putting back"]), decode(v).map(Answer::Undo))
            }
            PipeCall::FingerprintsRefresh(p) => self.refresh(p.program_ids.as_ref()),
            PipeCall::FingerprintsState(_) => {
                let mut v = fixture("state");
                let s = self.lock();
                let recorded = self
                    .programs
                    .keys()
                    .filter(|id| s.recorded.contains(*id))
                    .count();
                v["programs"] = json!(self.programs.len());
                v["recorded"] = json!(recorded);
                if let Some(last) = s.last {
                    v["last"] = json!(last.0);
                }
                (false, vec![], decode(v).map(Answer::FingerprintState))
            }
            other => (
                false,
                vec![],
                Err(ClientError::NotAvailable(format!(
                    "The sample has no answer for {}.",
                    other.method().name()
                ))),
            ),
        }
    }

    fn set_scan(&self, items: Vec<Value>) {
        let mut state = self.lock();
        state.items = items;
        state.agent_rev = 1;
    }

    fn agent_answer(&self, request: &PipeCall) -> Result<Answer, ClientError> {
        use purge_model::CandidateId;
        use purge_model::agent::{ProbeVerdict, RuleId, UntrustedString};

        let scan: ScanId = decode(fixture("scan")["scan_id"].clone())?;
        let mut state = self.lock();
        let (asked, rev) = match request {
            PipeCall::AgentView(p) => (p.scan_id, state.agent_rev),
            PipeCall::AgentAnnotate(p) => (p.scan_id, p.rev),
            PipeCall::AgentProbesSubmit(p) => (p.scan_id, p.rev),
            _ => return Err(runtime("Unknown sample assistant request.", None)),
        };
        if asked != scan || rev != state.agent_rev || state.items.len() < 2 {
            return Err(runtime("The sample scan has changed.", None));
        }
        match request {
            PipeCall::AgentView(_) => {
                let first = state
                    .items
                    .iter()
                    .find(|row| row["band"] == "Weak")
                    .or_else(|| state.items.iter().find(|row| row["band"] == "Likely"))
                    .unwrap_or(&state.items[0]);
                let second = state
                    .items
                    .iter()
                    .find(|row| row["preselected"] == true && *row != first)
                    .or_else(|| {
                        state
                            .items
                            .iter()
                            .find(|row| *row != first && row["band"] != "Blocked")
                    })
                    .ok_or_else(|| runtime("There is no second sample item.", None))?;
                let first: CandidateRow = decode(first.clone())?;
                let second: CandidateRow = decode(second.clone())?;
                purge_client::sample::agent_view(
                    scan,
                    rev,
                    &state.program.name,
                    state.items.len().saturating_sub(2),
                    &first,
                    &second,
                )
                .map(Answer::AgentView)
            }
            PipeCall::AgentAnnotate(p) => {
                let mut answer = AnnotateResult {
                    rev,
                    applied: Vec::new(),
                    dropped: Vec::new(),
                    changed: Vec::new(),
                };
                for advice in p.advice.as_slice() {
                    if state
                        .items
                        .iter()
                        .any(|row| row["candidate_id"] == advice.id.to_string())
                    {
                        answer.applied.push(advice.id);
                    } else {
                        answer.dropped.push(Dropped {
                            id: advice.id,
                            why: DropWhy::NotInScan,
                        });
                    }
                }
                if !answer.applied.is_empty() {
                    state.agent_rev += 1;
                }
                answer.rev = state.agent_rev;
                Ok(Answer::AgentAnnotated(answer))
            }
            PipeCall::AgentProbesSubmit(p) => {
                const ID: &str = "c-5a5a00000000a551";
                let mut verdicts = Vec::new();
                for probe in p.probes.as_slice() {
                    let verdict = match probe.render().as_str() {
                        r"%LOCALAPPDATA%\SampleApp\Cache" => {
                            let id = CandidateId(ID.to_owned());
                            if state.items.iter().any(|r| r["candidate_id"] == ID) {
                                ProbeVerdict::Duplicate { id }
                            } else {
                                state.items.push(json!({
                                    "candidate_id": ID, "band": "Likely", "kind": "folder",
                                    "category": "Cache", "display_name": r"%LOCALAPPDATA%\SampleApp\Cache",
                                    "warnings": [], "preselected": false
                                }));
                                state.agent_rev += 1;
                                ProbeVerdict::Candidate { id }
                            }
                        }
                        place => {
                            let other = place == r"%APPDATA%\Thunderbird";
                            let rule = if other {
                                "fs.other-app-root"
                            } else {
                                "PROBE-NO-EVIDENCE"
                            };
                            ProbeVerdict::Rejected {
                                rule_id: RuleId::new(rule)
                                    .ok_or_else(|| runtime("Invalid sample rule.", None))?,
                                app: other
                                    .then(|| UntrustedString::unscrubbed("Mozilla Thunderbird")),
                            }
                        }
                    };
                    verdicts.push(ProbeOutcome {
                        probe_id: probe.id,
                        verdict,
                    });
                }
                Ok(Answer::AgentProbes(ProbesResult {
                    rev: state.agent_rev,
                    verdicts,
                }))
            }
            _ => Err(runtime("Unknown sample assistant request.", None)),
        }
    }

    /// `fingerprints.refresh` (M4 F3), as M4-PREHARVEST answers it: every program not recorded by a
    /// run of this session is "recorded", one progress line "Recording i of n: <name>" each, the
    /// others count as unchanged; the unnamed entry fails with its reason. The ids only narrow the
    /// sample's own list, as in the broker. Each program is recorded once its step has passed
    /// (`request`), so a `$/cancel` keeps what was recorded before it.
    fn refresh(
        &self,
        only: Option<&NonEmpty<ProgramId>>,
    ) -> (bool, Vec<Phase>, Result<Answer, ClientError>) {
        let current = self.lock().current.clone();
        let mut names: Vec<(ProgramId, String)> = self
            .programs
            .iter()
            .filter(|(id, _)| only.is_none_or(|ids| ids.as_slice().contains(id)))
            .map(|(id, p)| (id.clone(), p.name.clone()))
            .collect();
        names.sort_by(|a, b| a.1.cmp(&b.1));
        let asked = names.len();
        names.retain(|(id, _)| !current.contains(id));
        let total = names.len();
        let steps: Vec<Phase> = names
            .iter()
            .enumerate()
            .map(|(k, (id, name))| Phase {
                text: format!("Recording {} of {total}: {name}", k + 1),
                program: Some(id.clone()),
                records: sample_refresh_failure(name).is_none(),
            })
            .collect();
        let failed: Vec<Value> = names
            .iter()
            .filter_map(|(id, name)| {
                sample_refresh_failure(name).map(
                    |reason| json!({"program": {"program_id": id, "name": name}, "reason": reason}),
                )
            })
            .collect();
        let mut v = fixture("refresh");
        v["recorded"] = json!(total - failed.len());
        v["unchanged"] = json!(asked - total);
        v["failed"] = json!(failed);
        v["removed"] = json!(0);
        v["cancelled"] = json!(false);
        if total > SAMPLE_WALK_PROGRAMS {
            v["warnings"] = json!([{"code": "refresh_run", "message": SAMPLE_WALK_WARNING}]);
        }
        (false, steps, decode(v).map(Answer::Refresh))
    }

    /// `leftovers.scan {program_id}` (M4 F3): the scan of a program removed outside Purge from its
    /// record, mode `external`. The policy's external rule ticks only what admin-only evidence
    /// shows: here the install folder stays Safe and ticked, the other Safe rows are Likely.
    fn scan_stored(&self, id: &ProgramId) -> (bool, Vec<Phase>, Result<Answer, ClientError>) {
        let name = purge_client::sample::sample_removed()
            .into_iter()
            .find(|p| p.program_id == *id)
            .map(|p| p.name)
            .or_else(|| self.programs.get(id).map(|p| p.name.clone()))
            .unwrap_or_default();
        self.lock().program = SampleProgram {
            name: name.clone(),
            ..SampleProgram::default()
        };
        let mut items = self.items();
        for (k, i) in items.iter_mut().enumerate() {
            if k > 0 && i["band"] == "Safe" {
                i["band"] = json!("Likely");
                i["preselected"] = json!(false);
            }
        }
        let count = |band: &str| items.iter().filter(|i| i["band"] == band).count();
        let mut v = fixture("scan");
        v["mode"] = json!("external");
        v["counts"] = json!({
            "safe": count("Safe"), "likely": count("Likely"), "weak": count("Weak"),
            "blocked": count("Blocked"),
            "preselected": items.iter().filter(|i| i["preselected"] == true).count(),
        });
        v["app_name"] = json!(name);
        v["program_id"] = json!(id);
        self.set_scan(items);
        (
            false,
            phases(&["Reading Purge's record", "Checking the registry"]),
            decode(v).map(Answer::Scan),
        )
    }

    /// `leftovers.scan {path}` (M4 F2): refused in the broker's words for a Windows folder, a
    /// folder of an installed sample program and one inside Documents; otherwise a forced scan with
    /// nothing ticked, the folder itself one unticked row.
    fn scan_folder(&self, path: &str) -> (bool, Vec<Phase>, Result<Answer, ClientError>) {
        let refused = sample_refusal(path, self.programs.values());
        if let Some((message, why)) = refused {
            return (false, vec![], Err(runtime(&message, Some(why))));
        }
        let folder = path.trim_end_matches('\\');
        let name = folder.rsplit('\\').next().unwrap_or(folder).to_owned();
        let rows = [
            (
                "Likely",
                "folder",
                "AppFiles",
                folder.to_owned(),
                Some(48_200_000),
            ),
            (
                "Likely",
                "folder",
                "AppData",
                format!(r"C:\Users\Sample\AppData\Roaming\{name}"),
                Some(310_000),
            ),
            (
                "Weak",
                "registry_key",
                "Registration",
                format!(r"HKCU\Software\{name}"),
                None,
            ),
        ];
        let items: Vec<Value> = rows
            .iter()
            .enumerate()
            .map(|(i, (band, kind, category, display, size))| {
                json!({
                    "candidate_id": format!("c-5a5b{:012x}", i + 1),
                    "band": band,
                    "kind": kind,
                    "category": category,
                    "display_name": display,
                    "owner_program": name,
                    "size_bytes": size,
                    "warnings": [],
                    "preselected": false,
                })
            })
            .collect();
        let count = |band: &str| items.iter().filter(|i| i["band"] == band).count();
        let mut v = fixture("scan");
        v["mode"] = json!("forced");
        v["app_name"] = json!(name);
        v["program_id"] = Value::Null;
        v["counts"] = json!({
            "safe": 0, "likely": count("Likely"), "weak": count("Weak"), "blocked": 0,
            "preselected": 0,
        });
        {
            let mut s = self.lock();
            s.items = items;
            s.agent_rev = 1;
            s.program = SampleProgram {
                name,
                location: folder.to_owned(),
                ..SampleProgram::default()
            };
        }
        (
            false,
            phases(&["Reading the folder", "Finding leftovers"]),
            decode(v).map(Answer::Scan),
        )
    }

    /// The made-up leftovers of the last prepared program.
    /// M5-UI: what a watched run of a traced sample left that only the watch saw: the
    /// uninstaller's copy of itself in Temp, and a folder it emptied but kept. Likely and not
    /// ticked (the trace tier cap); their evidence lines are the policy's. Empty for any other run.
    fn traced_items(&self) -> Vec<Value> {
        let mut s = self.lock();
        s.traced.clear();
        if !s.watched || !leaves_traces(&s.program.name) {
            return Vec::new();
        }
        let short: String = s
            .program
            .name
            .split_whitespace()
            .next()
            .unwrap_or("Sample")
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect();
        let rows = [
            (
                "file",
                "AppFiles",
                r"C:\Users\Sample\AppData\Local\Temp\~nsu.tmp\Un_A.exe".to_owned(),
                Some(61_440_u64),
                vec![purge_model::TRACED_LINE.to_owned()],
            ),
            (
                "folder",
                "AppData",
                format!(r"C:\Users\Sample\AppData\Local\{short}-updater"),
                None,
                vec![format!(
                    "{}14 items{}",
                    purge_model::TRACED_CLEARED_START,
                    purge_model::TRACED_CLEARED_END
                )],
            ),
        ];
        let name = s.program.name.clone();
        rows.into_iter()
            .enumerate()
            .map(|(i, (kind, category, display, size, lines))| {
                let id = format!("c-5a5a{:012x}", 0x10 + i);
                s.traced.insert(id.clone(), lines);
                json!({
                    "candidate_id": id,
                    "band": "Likely",
                    "kind": kind,
                    "category": category,
                    "display_name": display,
                    "owner_program": name,
                    "size_bytes": size,
                    "warnings": [{
                        "code": purge_rpc::methods::row_mark::NEW_SCANNER,
                        "message": "Found by the uninstall watch. Purge never ticks it for you.",
                    }],
                    "preselected": false,
                })
            })
            .collect()
    }

    fn items(&self) -> Vec<Value> {
        let program = self.lock().program.clone();
        let name = if program.name.is_empty() {
            "Sample".to_owned()
        } else {
            program.name.clone()
        };
        let short: String = name
            .split_whitespace()
            .next()
            .unwrap_or("Sample")
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect();
        let folder = if program.location.is_empty() {
            format!(r"C:\Program Files\{short}")
        } else {
            program.location.clone()
        };
        // Band, kind, category, path (empty: made from the name), size, preselected.
        let rows: [Row<'_>; 9] = [
            (
                "Safe",
                "folder",
                "AppFiles",
                &folder,
                Some(18_400_000),
                true,
            ),
            ("Safe", "folder", "AppData", "", Some(2_300_000), true),
            ("Safe", "registry_key", "Registration", "", None, true),
            ("Safe", "task", "Startup", "", None, true),
            ("Likely", "folder", "Cache", "", Some(540_000), false),
            ("Likely", "file", "UserData", "", Some(812), false),
            ("Weak", "registry_key", "Registration", "", None, false),
            (
                "Blocked",
                "folder",
                "System",
                r"C:\Windows\System32\drivers",
                None,
                false,
            ),
            ("Safe", "file", "Startup", "", Some(2_100), true),
        ];
        let made = [
            String::new(),
            format!(r"C:\Users\Sample\AppData\Roaming\{short}"),
            format!(r"HKCU\Software\{short}"),
            format!(r"\{short} Update Task"),
            format!(r"C:\Users\Sample\AppData\Local\{short}\Cache"),
            format!(r"C:\Users\Sample\Documents\{short}\settings.json"),
            format!(r"HKLM\SOFTWARE\Classes\{short}.Document"),
            String::new(),
            format!(r"C:\Users\Sample\Desktop\{name}.lnk"),
        ];
        rows.iter()
            .zip(made)
            .enumerate()
            .map(|(i, ((band, kind, category, fixed, size, pre), made))| {
                let (kind, display) = if i == 0 && name.contains("Firefox") {
                    ("file", format!(r"{folder}\update-helper.exe"))
                } else if fixed.is_empty() {
                    (*kind, made)
                } else {
                    (*kind, fixed.to_string())
                };
                let warnings = if *category == "UserData" {
                    json!([{
                        "code": purge_rpc::methods::row_mark::PRESELECTION_REASON,
                        "message": "This file may contain settings or other data you want to keep. Purge leaves personal files unticked so you can decide whether to move them.",
                    }])
                } else {
                    json!([])
                };
                json!({
                    "candidate_id": format!("c-5a5a{:012x}", i + 1),
                    "band": band,
                    "kind": kind,
                    "category": category,
                    "display_name": display,
                    "owner_program": name,
                    "size_bytes": size,
                    "warnings": warnings,
                    "preselected": pre,
                })
            })
            .chain(m4_rows(&short, &name))
            .collect()
    }
}

/// M4-LEFTOVERS-UI: a row of each new kind of the Leftovers page, after the nine older ones, with
/// the row marks and lines the broker's `scan::row` gives them (docs/M4_PLAN.md F4, F5, F6): a new
/// scanner's, a knowledge pack's, a Tidy-up key, another user's folder and a Defender exclusion
/// (report-only, with its "Open Settings" hint). None is preselected, as from the broker.
fn m4_rows(short: &str, name: &str) -> Vec<Value> {
    use purge_rpc::methods::row_mark;
    let mark = |code: &str, message: &str| json!({ "code": code, "message": message });
    let new = || {
        mark(
            row_mark::NEW_SCANNER,
            "Not ticked: this kind of leftover is new in this version",
        )
    };
    let report_only = || {
        mark(
            row_mark::REPORT_ONLY,
            "Shown only: Purge does not remove this kind of item.",
        )
    };
    let rows = [
        (
            "Likely",
            "registry_key",
            "Registration",
            format!(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\{short}.App"
            ),
            None,
            vec![new()],
        ),
        (
            "Likely",
            "folder",
            "AppData",
            format!(r"C:\Users\Sample\AppData\Local\{short}\Crash Reports"),
            Some(96_000),
            vec![
                new(),
                mark(
                    row_mark::KB_PACK,
                    "From a knowledge pack: Purge never ticks it for you.",
                ),
            ],
        ),
        (
            "Likely",
            "registry_key",
            "Registration",
            format!(r"HKLM\SOFTWARE\{short}\Settings"),
            None,
            vec![
                new(),
                mark(
                    purge_ui_model::leftovers::TIDY_UP_MARK,
                    "Tidy-up: an empty key the program left; Purge never ticks it for you.",
                ),
            ],
        ),
        (
            "Blocked",
            "folder",
            "AppData",
            format!(r"C:\Users\Alex\AppData\Roaming\{short}"),
            Some(1_250_000),
            vec![
                mark(
                    row_mark::OTHER_PROFILE,
                    "Kept: in Alex's profile. Purge does not change other users' files; that user can remove it by running Purge",
                ),
                report_only(),
            ],
        ),
        (
            "Likely",
            "registry_value",
            "System",
            format!(
                r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Program Files\{short}"
            ),
            None,
            vec![report_only(), new()],
        ),
    ];
    rows.into_iter()
        .enumerate()
        .map(|(i, (band, kind, category, display, size, warnings))| {
            json!({
                "candidate_id": format!("c-5a5a{:012x}", i + 10),
                "band": band,
                "kind": kind,
                "category": category,
                "display_name": display,
                "owner_program": name,
                "size_bytes": size,
                "warnings": warnings,
                "preselected": false,
            })
        })
        .collect()
}

impl Broker for SampleBroker {
    fn hello(&self) -> &EngineHello {
        &self.hello
    }

    fn is_live(&self) -> bool {
        self.lock().live
    }

    fn closed_reason(&self) -> Option<String> {
        (!self.is_live()).then(|| CLOSED.to_owned())
    }

    fn allow_foreground(&self) {}

    fn request(&self, request: PipeCall) -> CallId {
        let call = CallId::next();
        if matches!(request, PipeCall::UninstallStopWait(_)) {
            let (_, _, answer) = self.answer(&request);
            self.sink.send(ClientEvent::Reply {
                call,
                result: answer,
            });
            return call;
        }
        let arp_grace_walk = matches!(request, PipeCall::UninstallRun(_))
            && WAIT_ARP_GRACE.swap(false, Ordering::Relaxed);
        let arp_reboot_walk = arp_grace_walk && WAIT_ARP_REBOOT.swap(false, Ordering::Relaxed);
        let (consent, phases, mut answer) = self.answer(&request);
        let program_name = self.lock().program.name.clone();
        if arp_grace_walk && let Ok(Answer::Run(ref mut run)) = answer {
            run.verify_gone = purge_model::VerifyGone::new(false, true, true);
            run.pending_reboot = arp_reboot_walk;
        }
        // A refresh goes one program at a time, slowly enough for its progress and its Cancel to
        // be seen (M4 F3); every other call spreads its steps over one pace step.
        let refresh = matches!(request, PipeCall::FingerprintsRefresh(_));
        let per_step = if refresh {
            self.pace.step / 4
        } else {
            self.pace.step / phases.len().max(1) as u32
        };
        // A completed plan.execute ends the real broker (it exits after the move); so does this.
        let ends = matches!(request, PipeCall::PlanExecute(_));
        let session = self.session;
        let sink = self.sink.clone();
        let state = self.state.clone();
        let pace = self.pace;
        // A cancelled call was answered by `cancel`; a closed session answers its calls in
        // flight as the real link does when it ends (sent: Purge cannot tell what was done).
        let gone = move |state: &Arc<Mutex<State>>, sink: &Sink| {
            let s = state.lock().unwrap_or_else(|e| e.into_inner());
            if s.cancelled.contains(&call) {
                return true;
            }
            if !s.live {
                sink.send(ClientEvent::Reply {
                    call,
                    result: Err(ClientError::Link {
                        reason: CLOSED.into(),
                        not_sent: false,
                    }),
                });
                return true;
            }
            false
        };
        if !self.is_live() {
            // Never sent: answered at once, as the real client answers a call on a closed link.
            self.sink.send(ClientEvent::Reply {
                call,
                result: Err(ClientError::Link {
                    reason: CLOSED.into(),
                    not_sent: true,
                }),
            });
            return call;
        }
        std::thread::spawn(move || {
            if consent {
                if let Ok(shown) =
                    serde_json::from_value(json!({"request": 1, "code": "A1B2-C3D4"}))
                {
                    sink.send(ClientEvent::ConsentShown {
                        call: Some(call),
                        shown,
                    });
                }
                std::thread::sleep(pace.prompt);
            }
            for (k, phase) in phases.iter().enumerate() {
                if gone(&state, &sink) {
                    return;
                }
                if let Ok(progress) = serde_json::from_value(json!({
                    "request": 1, "phase": phase.text, "done": k, "total": phases.len(),
                    "program_id": phase.program,
                })) {
                    sink.send(ClientEvent::Progress { call, progress });
                }
                std::thread::sleep(per_step);
                // M4 F3: the program is recorded once its step has passed, unless the call was
                // cancelled meanwhile (then it was not written).
                if phase.records
                    && let Some(id) = &phase.program
                {
                    let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                    if s.cancelled.contains(&call) || !s.live {
                        continue;
                    }
                    s.recorded.insert(id.clone());
                    s.current.insert(id.clone());
                    s.last = Some(file_time_now());
                }
            }
            if arp_grace_walk {
                if gone(&state, &sink) {
                    return;
                }
                struct SampleGraceGuard {
                    state: Arc<Mutex<State>>,
                    generation: u64,
                }
                impl Drop for SampleGraceGuard {
                    fn drop(&mut self) {
                        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if s.grace_active == Some(self.generation) {
                            s.grace_active = None;
                            s.in_grace = false;
                            s.stop_grace_for = None;
                        }
                    }
                }
                let generation = {
                    let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                    s.grace_gen = s.grace_gen.wrapping_add(1).max(1);
                    let generation = s.grace_gen;
                    s.grace_active = Some(generation);
                    s.in_grace = true;
                    s.stop_grace_for = None;
                    generation
                };
                let guard = SampleGraceGuard {
                    state: Arc::clone(&state),
                    generation,
                };
                let display = if program_name.is_empty() {
                    "the program"
                } else {
                    program_name.as_str()
                };
                if let Ok(progress) = serde_json::from_value(json!({
                    "request": 1,
                    "phase": format!(
                        "The uninstaller has finished. Waiting up to 3 minutes for Windows to \
                         remove {display} from the installed programs list."
                    ),
                    "done": phases.len(),
                    "grace_wait_secs": 180,
                })) {
                    sink.send(ClientEvent::Progress { call, progress });
                }
                let deadline = std::time::Instant::now() + Duration::from_secs(15);
                while std::time::Instant::now() < deadline {
                    let stop = {
                        let s = state.lock().unwrap_or_else(|e| e.into_inner());
                        s.grace_active == Some(generation)
                            && s.in_grace
                            && s.stop_grace_for == Some(generation)
                    };
                    if stop || gone(&state, &sink) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                drop(guard);
                if gone(&state, &sink) {
                    return;
                }
                let end_line = if arp_reboot_walk {
                    "The uninstaller finishes after a restart. Purge checks what is left anyway."
                } else {
                    "Stopped waiting after 1 s; Purge checks what is left anyway."
                };
                if let Ok(progress) = serde_json::from_value(json!({
                    "request": 1,
                    "phase": end_line,
                    "done": phases.len() + 1,
                    "grace_wait_secs": 0,
                })) {
                    sink.send(ClientEvent::Progress { call, progress });
                }
            } else if phases.is_empty() {
                std::thread::sleep(pace.step / 4);
            }
            if gone(&state, &sink) {
                return;
            }
            let ok = answer.is_ok();
            sink.send(ClientEvent::Reply {
                call,
                result: answer,
            });
            if ends && ok {
                state.lock().unwrap_or_else(|e| e.into_inner()).live = false;
                sink.send(ClientEvent::BrokerClosed {
                    session,
                    reason: "The administrator part exited after the move.".into(),
                });
            }
        });
        call
    }

    fn cancel(&self, call: CallId) {
        self.lock().cancelled.insert(call);
        self.sink.send(ClientEvent::Reply {
            call,
            result: Err(ClientError::Cancelled),
        });
    }

    fn stop_probe(&self, _call: CallId) {
        // The sample settles probes before scheduling delivery. Its settled reply still arrives.
    }

    fn close(&self) {
        let was = std::mem::replace(&mut self.lock().live, false);
        if was {
            self.sink.send(ClientEvent::BrokerClosed {
                session: self.session,
                reason: CLOSED.into(),
            });
        }
    }

    fn session(&self) -> u64 {
        self.session
    }
}

/// Deterministic catalogue scenarios used by the sample editor and its hidden walk.
pub(crate) fn model_catalogue(address: &str) -> Result<Vec<String>, purge_assist::Failure> {
    match address {
        "http://127.0.0.1:11435" => Err(purge_assist::Failure::TimedOut),
        "http://127.0.0.1:11436" => Ok(Vec::new()),
        _ => Ok(vec!["llama3".into(), "qwen2.5".into()]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use purge_rpc::methods::{NonEmpty, ProgramsParams, ScanSessionParams};
    use std::sync::mpsc::channel;

    fn pid() -> ProgramId {
        "HKLM|64|7-Zip".parse().expect("a program id")
    }

    fn portable() -> ProgramId {
        "HKLM|64|PortableTool".parse().expect("a program id")
    }

    fn prepare(
        b: &SampleBroker,
        rx: &std::sync::mpsc::Receiver<ClientEvent>,
        id: ProgramId,
    ) -> purge_rpc::methods::Prepared {
        let call = b.request(PipeCall::UninstallPrepare(ProgramsParams {
            program_ids: NonEmpty::new(vec![id]).expect("one"),
        }));
        let Answer::Prepare(p) = reply(rx, call) else {
            panic!("a prepare")
        };
        p.programs.into_iter().next().expect("one program")
    }

    fn scan_session(
        b: &SampleBroker,
        rx: &std::sync::mpsc::Receiver<ClientEvent>,
        session_id: purge_rpc::methods::UninstallSessionId,
        forced: bool,
    ) -> Vec<purge_rpc::methods::CandidateRow> {
        let Answer::Scan(scan) = reply(
            rx,
            b.request(PipeCall::LeftoversScan(LeftoversScanParams::Session(
                ScanSessionParams {
                    session_id,
                    forced,
                    other_profiles: false,
                },
            ))),
        ) else {
            panic!("a scan")
        };
        assert_eq!(scan.mode, purge_model::ScanMode::Forced);
        assert_eq!((scan.counts.preselected, scan.counts.safe), (0, 0));
        let call = b.request(PipeCall::ScanCandidates(
            purge_rpc::methods::CandidatesParams {
                scan_id: scan.scan_id,
                offset: 0,
                limit: serde_json::from_value(json!(500)).expect("a limit"),
            },
        ));
        let Answer::Candidates(page) = reply(rx, call) else {
            panic!("candidates")
        };
        page.items
    }

    /// M4 F1 on `--sample`: an entry with no uninstall command is prepared `no_command` and its
    /// run is refused; a session whose uninstaller never ran scans forced, with nothing ticked.
    #[test]
    fn a_forced_removal_is_prepared_and_scanned_as_the_broker_will() {
        let (tx, rx) = channel();
        let sink = Sink::new(tx, Arc::new(|| {}));
        let mut programs = HashMap::new();
        programs.insert(
            portable(),
            SampleProgram {
                name: "Portable Tool".into(),
                no_command: true,
                ..SampleProgram::default()
            },
        );
        programs.insert(
            pid(),
            SampleProgram {
                name: "7-Zip".into(),
                location: r"C:\Program Files\7-Zip".into(),
                ..SampleProgram::default()
            },
        );
        let pace = Pace {
            step: Duration::from_millis(4),
            prompt: Duration::from_millis(4),
        };
        let b = SampleBroker::new(sink, programs, pace);
        let p = prepare(&b, &rx, portable());
        assert_eq!(
            p.uninstaller,
            purge_rpc::methods::UninstallerState::NoCommand
        );
        assert!(p.command.is_empty());
        let call = b.request(PipeCall::UninstallRun(purge_rpc::methods::RunParams {
            session_id: p.session_id,
            quiet: false,
            restore_point: None,
            watch: true,
        }));
        let Err(ClientError::Rpc(e)) = result(&rx, call) else {
            panic!("nothing to run")
        };
        assert_eq!(e.kind.as_deref(), Some("runtime"));
        let items = scan_session(&b, &rx, p.session_id, false);
        assert!(items.iter().all(|i| !i.preselected), "never ran: forced");
        // A program with a command, scanned without running it: forced too.
        let p = prepare(&b, &rx, pid());
        assert!(p.uninstaller.is_present());
        let items = scan_session(&b, &rx, p.session_id, true);
        assert!(!items.is_empty() && items.iter().all(|i| !i.preselected));
    }

    fn broker() -> (SampleBroker, std::sync::mpsc::Receiver<ClientEvent>) {
        let (tx, rx) = channel();
        let sink = Sink::new(tx, Arc::new(|| {}));
        let mut programs = HashMap::new();
        programs.insert(
            pid(),
            SampleProgram {
                name: "7-Zip 24.08 (x64)".into(),
                location: r"C:\Program Files\7-Zip".into(),
                uninstall: r#""C:\Program Files\7-Zip\Uninstall.exe""#.into(),
                quiet: true,
                no_command: false,
                root: String::new(),
            },
        );
        let pace = Pace {
            step: Duration::from_millis(4),
            prompt: Duration::from_millis(4),
        };
        (SampleBroker::new(sink, programs, pace), rx)
    }

    fn reply(rx: &std::sync::mpsc::Receiver<ClientEvent>, call: CallId) -> Answer {
        loop {
            match rx.recv_timeout(Duration::from_secs(5)).expect("an event") {
                ClientEvent::Reply { call: c, result } if c == call => {
                    return result.expect("an answer");
                }
                _ => {}
            }
        }
    }

    #[test]
    fn every_fixture_the_sample_answers_with_parses() {
        let (b, rx) = broker();
        let id = pid();
        let call = b.request(PipeCall::UninstallPrepare(ProgramsParams {
            program_ids: NonEmpty::new(vec![id.clone()]).expect("one"),
        }));
        let Answer::Prepare(p) = reply(&rx, call) else {
            panic!("a prepare")
        };
        assert_eq!(p.programs[0].program_id, id);
        assert!(p.programs[0].quiet_command.is_some());
        let Answer::Scan(scan) = reply(
            &rx,
            b.request(PipeCall::LeftoversScan(LeftoversScanParams::Session(
                ScanSessionParams {
                    session_id: p.programs[0].session_id,
                    forced: false,
                    other_profiles: false,
                },
            ))),
        ) else {
            panic!("a scan")
        };
        let call = b.request(PipeCall::ScanCandidates(
            purge_rpc::methods::CandidatesParams {
                scan_id: scan.scan_id,
                offset: 0,
                limit: serde_json::from_value(json!(500)).expect("a limit"),
            },
        ));
        let Answer::Candidates(page) = reply(&rx, call) else {
            panic!("candidates")
        };
        // The nine older rows, then one of each kind M4 added (`m4_rows`), all of them parsed.
        assert_eq!(page.items.len(), 14);
        assert!(page.items[0].display_name.contains("7-Zip"));
        assert!(
            page.items[9..]
                .iter()
                .all(|i| !i.preselected && !i.warnings.is_empty())
        );
        for stem in ["run", "observed", "plan", "exec"] {
            assert!(!fixture(stem).is_null(), "{stem}");
        }
        let _: purge_rpc::methods::RunResult = decode(fixture("run")).expect("run");
        let _: purge_rpc::methods::PlanCreated = decode(fixture("plan")).expect("plan");
        let _: purge_rpc::methods::ExecResult = decode(fixture("exec")).expect("exec");
    }

    /// The answer of `call`, error or not.
    fn result(
        rx: &std::sync::mpsc::Receiver<ClientEvent>,
        call: CallId,
    ) -> Result<Answer, ClientError> {
        loop {
            match rx.recv_timeout(Duration::from_secs(5)).expect("an event") {
                ClientEvent::Reply { call: c, result } if c == call => return result,
                _ => {}
            }
        }
    }

    fn scan_path(b: &SampleBroker, path: &str) -> CallId {
        b.request(PipeCall::LeftoversScan(LeftoversScanParams::Path(
            purge_rpc::methods::ScanPathParams {
                path: path.parse().expect("a folder path"),
                other_profiles: false,
            },
        )))
    }

    /// M4 F2 on `--sample`: a refused folder answers the broker's words and its reason code; an
    /// accepted one is a forced scan with nothing ticked and the folder as one row.
    #[test]
    fn a_folder_scan_is_refused_in_the_brokers_words_or_forced_with_nothing_ticked() {
        let (b, rx) = broker();
        for (path, code) in [
            (r"C:\Windows\System32", "deny_listed"),
            (r"C:\", "deny_listed"),
            (r"C:\Program Files\7-Zip", "other_app"),
            (r"C:\Program Files\7-Zip\Lang", "other_app"),
            (r"C:\Program Files", "other_app"),
            (r"C:\Users\Sample\Documents\Tool", "known_folder"),
        ] {
            let Err(ClientError::Rpc(error)) = result(&rx, scan_path(&b, path)) else {
                panic!("{path} is refused")
            };
            assert_eq!(error.kind.as_deref(), Some("runtime"), "{path}");
            let Some(ErrorData::Runtime {
                refused: Some(refused),
                message,
                ..
            }) = error.data
            else {
                panic!("{path}: a reason code")
            };
            assert_eq!(
                serde_json::to_value(&refused).expect("json")["code"],
                code,
                "{path}"
            );
            assert_eq!(message, error.message, "{path}");
        }
        let call = scan_path(&b, r"D:\PortableApps\Notepad2");
        let Answer::Scan(scan) = reply(&rx, call) else {
            panic!("a scan")
        };
        assert_eq!(scan.mode, purge_model::ScanMode::Forced);
        assert_eq!(scan.app_name.as_deref(), Some("Notepad2"));
        assert_eq!(scan.counts.preselected, 0);
        assert_eq!(scan.counts.safe, 0);
        let call = b.request(PipeCall::ScanCandidates(
            purge_rpc::methods::CandidatesParams {
                scan_id: scan.scan_id,
                offset: 0,
                limit: serde_json::from_value(json!(500)).expect("a limit"),
            },
        ));
        let Answer::Candidates(page) = reply(&rx, call) else {
            panic!("candidates")
        };
        assert!(page.items.iter().all(|i| !i.preselected));
        let folders: Vec<_> = page
            .items
            .iter()
            .filter(|i| i.display_name == r"D:\PortableApps\Notepad2")
            .collect();
        assert_eq!(folders.len(), 1, "the folder is one row");
    }

    /// M4 F3 on `--sample`: a refresh reports one progress line per program, then the state counts
    /// every program as recorded.
    #[test]
    fn a_refresh_records_every_program_with_a_progress_line_each() {
        let (b, rx) = broker();
        let state = |rx: &std::sync::mpsc::Receiver<ClientEvent>| {
            let call = b.request(PipeCall::FingerprintsState(purge_rpc::methods::NoParams {}));
            let Answer::FingerprintState(state) = reply(rx, call) else {
                panic!("a state")
            };
            state
        };
        let before = state(&rx);
        assert_eq!(before.programs, 1);
        assert_eq!(before.recorded, 1, "7-Zip has a made-up record");
        assert_eq!(before.last, state(&rx).last, "no run yet");
        let call = b.request(PipeCall::FingerprintsRefresh(
            purge_rpc::methods::RefreshParams::default(),
        ));
        let mut lines = Vec::new();
        let answer = loop {
            match rx.recv_timeout(Duration::from_secs(5)).expect("an event") {
                ClientEvent::Progress { call: c, progress } if c == call => lines.push(progress),
                ClientEvent::Reply { call: c, result } if c == call => break result,
                _ => {}
            }
        };
        let Ok(Answer::Refresh(done)) = answer else {
            panic!("a refresh: {answer:?}")
        };
        assert_eq!(done.recorded, 1);
        assert!(!done.cancelled);
        assert!(done.warnings.is_empty(), "one program: the walk is shared");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].program_id, Some(pid()));
        assert!(lines[0].phase.contains("7-Zip"), "{}", lines[0].phase);
        assert_eq!(lines[0].phase, "Recording 1 of 1: 7-Zip 24.08 (x64)");
        assert_eq!((lines[0].done, lines[0].total), (0, Some(1)));
        let after = state(&rx);
        assert_eq!(after.recorded, 1);
        assert!(after.last.is_some(), "the run's time");
        // A second run finds it recorded already.
        let call = b.request(PipeCall::FingerprintsRefresh(
            purge_rpc::methods::RefreshParams::default(),
        ));
        let Answer::Refresh(again) = reply(&rx, call) else {
            panic!("a refresh")
        };
        assert_eq!((again.recorded, again.unchanged), (0, 1));
    }

    /// M4 F3: the unnamed entry is listed as failed with its reason, a cancel stops the run between
    /// two programs with what was recorded kept, and a removed program with a record scans
    /// `external`.
    #[test]
    fn a_refresh_lists_what_failed_a_cancel_keeps_what_was_recorded() {
        let (tx, rx) = channel();
        let sink = Sink::new(tx, Arc::new(|| {}));
        let mut programs = HashMap::new();
        for name in [
            "Alpha",
            "Beta",
            "{E7F8A9B0-C1D2-4E3F-A4B5-C6D7E8F9A0B1}",
            "Zoom",
        ] {
            programs.insert(
                format!("HKLM|64|{name}")
                    .parse::<ProgramId>()
                    .expect("an id"),
                SampleProgram {
                    name: name.into(),
                    ..SampleProgram::default()
                },
            );
        }
        let pace = Pace {
            step: Duration::from_millis(60),
            prompt: Duration::from_millis(4),
        };
        let b = SampleBroker::new(sink, programs, pace);
        let call = b.request(PipeCall::FingerprintsRefresh(
            purge_rpc::methods::RefreshParams::default(),
        ));
        let Answer::Refresh(done) = reply(&rx, call) else {
            panic!("a refresh")
        };
        assert_eq!(done.recorded, 3);
        assert_eq!(done.failed.len(), 1);
        assert!(done.failed[0].program.name.starts_with("{E7F8"));
        assert!(done.failed[0].reason.starts_with("It could not be read"));
        // Four programs pass the sample walk's cap: the run warns as the broker does.
        assert_eq!(done.warnings.len(), 1);
        assert_eq!(done.warnings[0].code, "refresh_run");
        assert!(done.warnings[0].message.contains("memory cap"));

        // A fresh session cancelled after its first program.
        let (tx, rx) = channel();
        let sink = Sink::new(tx, Arc::new(|| {}));
        let mut programs = HashMap::new();
        for name in ["Alpha", "Beta", "Gamma", "Zoom"] {
            programs.insert(
                format!("HKLM|64|{name}")
                    .parse::<ProgramId>()
                    .expect("an id"),
                SampleProgram {
                    name: name.into(),
                    ..SampleProgram::default()
                },
            );
        }
        let b = SampleBroker::new(sink, programs, pace);
        let zoom: ProgramId = "HKLM|64|Zoom".parse().expect("an id");
        assert!(
            !b.lock().recorded.contains(&zoom),
            "Zoom starts with no record"
        );
        let call = b.request(PipeCall::FingerprintsRefresh(
            purge_rpc::methods::RefreshParams::default(),
        ));
        loop {
            if let ClientEvent::Progress { call: c, progress } =
                rx.recv_timeout(Duration::from_secs(5)).expect("an event")
                && c == call
                && progress.done == 1
            {
                break;
            }
        }
        b.cancel(call);
        std::thread::sleep(Duration::from_millis(150));
        let current = b.lock().current.len();
        assert!(
            (1..4).contains(&current),
            "{current} recorded before the stop"
        );
        assert!(
            !b.lock().recorded.contains(&zoom),
            "Zoom (the last) was not reached"
        );

        // A removed program with a record: `leftovers.stored` lists it, its scan is external.
        let notion = purge_client::sample::sample_removed()[0].program_id.clone();
        let slack = purge_client::sample::sample_removed()[1].program_id.clone();
        let call = b.request(PipeCall::LeftoversStored(ProgramsParams {
            program_ids: NonEmpty::new(vec![notion.clone(), slack]).expect("two"),
        }));
        let Answer::Stored(stored) = reply(&rx, call) else {
            panic!("stored")
        };
        assert_eq!(stored.stored, vec![notion.clone()]);
        let call = b.request(PipeCall::LeftoversScan(LeftoversScanParams::Stored(
            purge_rpc::methods::ScanStoredParams {
                program_id: notion,
                other_profiles: false,
            },
        )));
        let Answer::Scan(scan) = reply(&rx, call) else {
            panic!("a scan")
        };
        assert_eq!(scan.mode, purge_model::ScanMode::External);
        assert_eq!(scan.app_name.as_deref(), Some("Notion"));
        assert_eq!((scan.counts.safe, scan.counts.preselected), (1, 1));
    }

    #[test]
    fn a_consent_call_shows_the_prompt_first_and_a_cancel_answers_once() {
        let (b, rx) = broker();
        let call = b.request(PipeCall::UndoRun(
            serde_json::from_value(json!({"session": "20251115T101502Z-9f3a6c1d2b7e4a50"}))
                .expect("undo params"),
        ));
        match rx.recv_timeout(Duration::from_secs(5)).expect("an event") {
            ClientEvent::ConsentShown { call: c, .. } => assert_eq!(c, Some(call)),
            other => panic!("the prompt first: {other:?}"),
        }
        assert!(matches!(reply(&rx, call), Answer::Undo(_)));
        let call = b.request(PipeCall::UndoRun(
            serde_json::from_value(json!({"session": "20251115T101502Z-9f3a6c1d2b7e4a50"}))
                .expect("undo params"),
        ));
        b.cancel(call);
        std::thread::sleep(Duration::from_millis(60));
        let replies = rx
            .try_iter()
            .filter(|e| matches!(e, ClientEvent::Reply { call: c, .. } if *c == call))
            .count();
        assert_eq!(replies, 1, "a cancelled call is answered once");
        b.close();
        assert!(!b.is_live());
    }

    #[test]
    fn closing_answers_the_calls_in_flight_and_refuses_new_ones() {
        let (b, rx) = broker();
        let call = b.request(PipeCall::UndoRun(
            serde_json::from_value(json!({"session": "20251115T101502Z-9f3a6c1d2b7e4a50"}))
                .expect("undo params"),
        ));
        b.close();
        let answer = loop {
            match rx.recv_timeout(Duration::from_secs(5)).expect("an answer") {
                ClientEvent::Reply { call: c, result } if c == call => break result,
                _ => {}
            }
        };
        assert!(
            matches!(
                answer,
                Err(ClientError::Link {
                    not_sent: false,
                    ..
                })
            ),
            "{answer:?}"
        );
        let late = b.request(PipeCall::UndoRun(
            serde_json::from_value(json!({"session": "20251115T101502Z-9f3a6c1d2b7e4a50"}))
                .expect("undo params"),
        ));
        let answer = loop {
            match rx.recv_timeout(Duration::from_secs(5)).expect("an answer") {
                ClientEvent::Reply { call: c, result } if c == late => break result,
                _ => {}
            }
        };
        assert!(
            matches!(answer, Err(ClientError::Link { not_sent: true, .. })),
            "{answer:?}"
        );
    }
}
