//! The sample engine (port of `Fake/FakeEngineClient.cs`): answers from embedded sample data shaped
//! like the engine's, with no process and no I/O. It backs `--sample`, the launch bench stub, and the
//! fallback when the real engine cannot be used ([`crate::startup`]).
//!
//! It answers on the calling thread, before [`Engine::request`] returns (the bench list after 20 ms on
//! a thread of its own). It changes nothing: [`Engine::can_change_pc`] is false, and routing or
//! running an uninstaller is [`ClientError::NotAvailable`], but for [`MEDIUM_SAMPLE`], whose route
//! and run are made up (M5-UI: the medium route's watch on `--sample`).
//!
//! The sample inventory is `sample/sample-inventory.json`, a `purge.inventory/0` document, turned into
//! rows, patches and details exactly as `bins/purge-engine/src/stdio.rs` does (`row_of`, `patch_of`,
//! `details_of`; no AppX package list, so only a `\WindowsApps\` location marks AppX). The C#
//! client's forecasts and quarantine samples are not ported: they belong to the CLI-era model types
//! the stdio protocol does not have.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use purge_model::BaselineTrust;
use purge_model::{InstallerKind, InventoryDoc, InventoryEntry, ProgramId, RunOutcome};
use purge_rpc::frame::RequestId;
use purge_rpc::methods::{
    ElevationType, InventoryChanges, KbList, KbPackInfo, MediumHello, ProgramDetails, ProgramPatch,
    ProgramRef, ProgramRow, ProgramSize, Progress, Route, RouteInfo, RunUserResult, StdioCall,
    StopWaitResult,
};
use purge_rpc::{BaselineBuild, BaselineStatus, EngineHello};

use crate::engine::Engine;
use crate::{Answer, CallId, ClientError, ClientEvent, ProgramIcon, ProgramList, RpcError, Sink};
use purge_rpc::error::{ErrorObject, LevelRefusal};

const INVENTORY: &str = include_str!("../sample/sample-inventory.json");
const SIZES: &str = include_str!("../sample/sample-sizes.json");

/// The answer of every request that would change the PC or need a real engine.
pub const NOT_LIVE: &str =
    "Sample data: no engine is connected, so nothing can be scanned, moved or put back.";

/// The sample user's SID.
const SAMPLE_SID: &str = "S-1-5-21-1000000001-2000000002-3000000003-1001";

#[derive(Debug, Default)]
struct SampleGraceInner {
    generation: u64,
    active_run: Option<u64>,
    in_grace: bool,
    stop_requested_for: Option<u64>,
}

#[derive(Debug, Default)]
struct SampleGrace(Mutex<SampleGraceInner>);

struct SampleGraceGuard {
    grace: Arc<SampleGrace>,
    generation: u64,
}

impl SampleGrace {
    fn begin_run(self: &Arc<Self>) -> SampleGraceGuard {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.generation = g.generation.wrapping_add(1).max(1);
        let generation = g.generation;
        g.active_run = Some(generation);
        g.in_grace = false;
        g.stop_requested_for = None;
        SampleGraceGuard {
            grace: Arc::clone(self),
            generation,
        }
    }

    fn request_stop(&self) -> bool {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(generation) = g.active_run
            && g.in_grace
        {
            g.stop_requested_for = Some(generation);
            true
        } else {
            false
        }
    }
}

impl SampleGraceGuard {
    fn enter_grace(&self) {
        let mut g = self.grace.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.active_run == Some(self.generation) {
            g.in_grace = true;
            g.stop_requested_for = None;
        }
    }

    fn leave_grace(&self) {
        let mut g = self.grace.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.active_run == Some(self.generation) {
            g.in_grace = false;
            g.stop_requested_for = None;
        }
    }

    fn should_stop(&self) -> bool {
        let g = self.grace.0.lock().unwrap_or_else(|e| e.into_inner());
        g.active_run == Some(self.generation)
            && g.in_grace
            && g.stop_requested_for == Some(self.generation)
    }
}

impl Drop for SampleGraceGuard {
    fn drop(&mut self) {
        let mut g = self.grace.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.active_run == Some(self.generation) {
            g.active_run = None;
            g.in_grace = false;
            g.stop_requested_for = None;
        }
    }
}

/// The sample engine.
pub struct SampleEngine {
    sink: Sink,
    entries: Vec<InventoryEntry>,
    sizes: HashMap<String, u64>,
    bench_rows: usize,
    grace: Arc<SampleGrace>,
}

impl fmt::Debug for SampleEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SampleEngine")
            .field("entries", &self.entries.len())
            .field("bench_rows", &self.bench_rows)
            .finish_non_exhaustive()
    }
}

impl SampleEngine {
    /// The sample engine. The embedded sample is checked by the tests, so it always reads; were it
    /// broken, the list would be empty rather than the UI failing.
    pub fn new(sink: Sink) -> SampleEngine {
        let entries = serde_json::from_str::<InventoryDoc>(INVENTORY)
            .map(|doc| doc.entries)
            .unwrap_or_default();
        let sizes = serde_json::from_str::<HashMap<String, u64>>(SIZES).unwrap_or_default();
        SampleEngine {
            sink,
            entries,
            sizes,
            bench_rows: 0,
            grace: Arc::new(SampleGrace::default()),
        }
    }

    /// The launch bench stub (M3 design 9.3): when above zero, `programs.list` answers after 20 ms
    /// with this many rows (the sample's, repeated with numbered ids and names), and no icons.
    pub fn with_bench_rows(mut self, rows: usize) -> SampleEngine {
        self.bench_rows = rows;
        self
    }

    /// The sample's `engine.hello`.
    pub fn hello() -> MediumHello {
        MediumHello {
            hello: EngineHello {
                version: "0.0.0-stub".into(),
                elevated: false,
                user_sid: SAMPLE_SID.into(),
                shell_sid: Some(SAMPLE_SID.into()),
                edition: "Professional".into(),
                build: 26300,
                ubr: 0,
                policy_version: "0".into(),
                baseline: BaselineStatus {
                    baseline_available: true,
                    baseline_trust: BaselineTrust::Exact,
                    baseline_view: None,
                    baseline_build: BaselineBuild::None {
                        reason: "sample data".into(),
                    },
                },
            },
            // The usual desktop account: an administrator's limited half.
            elevation_type: ElevationType::Limited,
            shell_matches: true,
        }
    }

    fn list(entries: &[InventoryEntry], bench_rows: usize) -> ProgramList {
        let mut rows = Vec::new();
        let mut patches = Vec::new();
        let mut push = |entry: &InventoryEntry| {
            rows.push(row_of(entry));
            patches.push(patch_of(entry));
        };
        if bench_rows == 0 || entries.is_empty() {
            entries.iter().for_each(&mut push);
        } else {
            for i in 0..bench_rows {
                let src = &entries[i % entries.len()];
                if i < entries.len() {
                    push(src);
                    continue;
                }
                let mut copy = src.clone();
                let key = format!("{}-{i}", src.program_id.key_name());
                copy.program_id = match src.program_id.hive_sid() {
                    None => ProgramId::machine(src.program_id.view(), key),
                    Some(sid) => ProgramId::user(sid.to_owned(), src.program_id.view(), key),
                }
                .unwrap_or_else(|_| src.program_id.clone());
                copy.display_name = format!("{} {i}", src.display_name);
                push(&copy);
            }
        }
        ProgramList { rows, patches }
    }

    fn icons(ids: &[ProgramId], px: u16) -> Vec<ProgramIcon> {
        ids.iter()
            .map(|id| ProgramIcon {
                program_id: id.clone(),
                px,
                bgra: Some(dot(&id.to_string(), px)),
            })
            .collect()
    }

    fn answer(&self, call: CallId, request: &StdioCall) -> Option<Result<Answer, ClientError>> {
        Some(match request {
            StdioCall::EngineHello(_) => Ok(Answer::MediumHello(SampleEngine::hello())),
            StdioCall::ProgramsList(_) => {
                return if self.bench_rows > 0 {
                    let list = SampleEngine::list(&self.entries, self.bench_rows);
                    let sink = self.sink.clone();
                    let spawned = std::thread::Builder::new()
                        .name("purge-sample-bench".into())
                        .spawn(move || {
                            std::thread::sleep(Duration::from_millis(20));
                            sink.send(ClientEvent::Reply {
                                call,
                                result: Ok(Answer::Programs(list)),
                            });
                        });
                    match spawned {
                        Ok(_) => None,
                        Err(e) => Some(Err(ClientError::NotAvailable(e.to_string()))),
                    }
                } else {
                    Some(Ok(Answer::Programs(SampleEngine::list(&self.entries, 0))))
                };
            }
            StdioCall::ProgramsGet(p) => Ok(Answer::Program(
                self.entries
                    .iter()
                    .find(|e| e.program_id == p.program_id)
                    .map(details_of),
            )),
            StdioCall::ProgramsIcons(p) => {
                if self.bench_rows == 0 && p.px >= 2 {
                    let icons = SampleEngine::icons(p.program_ids.as_slice(), p.px);
                    self.sink.send(ClientEvent::Icons { call, icons });
                }
                Ok(Answer::Done)
            }
            StdioCall::ProgramsSizes(p) => {
                let sizes: Vec<ProgramSize> = p
                    .program_ids
                    .as_slice()
                    .iter()
                    .filter_map(|id| {
                        self.sizes.get(&id.to_string()).map(|&bytes| ProgramSize {
                            program_id: id.clone(),
                            bytes: Some(bytes),
                        })
                    })
                    .collect();
                if !sizes.is_empty() {
                    self.sink.send(ClientEvent::Sizes { call, sizes });
                }
                Ok(Answer::Done)
            }
            StdioCall::InventoryChanges(_) => Ok(Answer::InventoryChanges(InventoryChanges {
                disappeared: sample_removed(),
                appeared: Vec::new(),
            })),
            // Sample data stores no list: nothing to forget.
            StdioCall::InventoryForget(_) => Ok(Answer::Done),
            // The sample's cleanups (`sample_history`), for History and Quarantine.
            StdioCall::HistoryIndex(_) => Ok(Answer::HistoryIndex(crate::sample_history::index())),
            // M5-UI: the sample's one program on the medium route answers both, made up and
            // with nothing run, so the watch of `uninstall.watch` can be walked; any other is not
            // the sample's to run.
            StdioCall::UninstallRoute(p) if sample_medium(&p.program_id) => {
                let command = self
                    .entries
                    .iter()
                    .find(|e| e.program_id == p.program_id)
                    .and_then(|e| e.uninstall_string.clone())
                    .unwrap_or_default();
                Ok(Answer::Route(RouteInfo {
                    route: Route::Medium,
                    quiet_command: Some(format!("{command} /S")),
                    command,
                    signer: Some(format!("{MEDIUM_SAMPLE} (sample)")),
                    running: Vec::new(),
                }))
            }
            StdioCall::UninstallRunUser(p) if sample_medium(&p.program_id) => {
                match sample_level_refusal() {
                    // UI-LEVEL: the engine's level rule, as the walk set it.
                    Some(refusal) => {
                        let error = ErrorObject::level_refused(
                            "start Purge normally: the sample engine plays the level rule",
                            refusal,
                        );
                        Err(ClientError::Rpc(RpcError {
                            code: error.code,
                            kind: Some("runtime".into()),
                            message: "start Purge normally: the sample engine plays the level rule"
                                .into(),
                            data: error.data,
                        }))
                    }
                    None if MEDIUM_ARP_WAIT.swap(false, Ordering::Relaxed) => {
                        let sink = self.sink.clone();
                        let grace = Arc::clone(&self.grace);
                        let program_id = p.program_id.clone();
                        let quiet = p.quiet;
                        let spawned = std::thread::Builder::new()
                            .name("purge-sample-medium-wait".into())
                            .spawn(move || {
                                let guard = grace.begin_run();
                                sink.send(ClientEvent::Progress {
                                    call,
                                    progress: Progress {
                                        request: RequestId(1),
                                        program_id: Some(program_id.clone()),
                                        phase: if quiet {
                                            "uninstall: running the quiet uninstaller and waiting for it"
                                        } else {
                                            "uninstall: running the uninstaller and waiting for it"
                                        }
                                        .into(),
                                        done: 1,
                                        total: None,
                                        grace_wait_secs: None,
                                    },
                                });
                                std::thread::sleep(Duration::from_millis(50));
                                guard.enter_grace();
                                sink.send(ClientEvent::Progress {
                                    call,
                                    progress: Progress {
                                        request: RequestId(1),
                                        program_id: Some(program_id.clone()),
                                        phase: format!(
                                            "The uninstaller has finished. Waiting up to 3 minutes \
                                             for Windows to remove {MEDIUM_SAMPLE} from the \
                                             installed programs list."
                                        ),
                                        done: 2,
                                        total: None,
                                        grace_wait_secs: Some(180),
                                    },
                                });
                                let deadline = std::time::Instant::now() + Duration::from_secs(15);
                                while std::time::Instant::now() < deadline {
                                    if guard.should_stop() {
                                        break;
                                    }
                                    std::thread::sleep(Duration::from_millis(20));
                                }
                                let stopped_early = guard.should_stop();
                                guard.leave_grace();
                                sink.send(ClientEvent::Progress {
                                    call,
                                    progress: Progress {
                                        request: RequestId(1),
                                        program_id: Some(program_id),
                                        phase: if stopped_early {
                                            "Stopped waiting after 1 s; Purge checks what is left anyway."
                                        } else {
                                            "The entry is still there after 3 minutes; Purge checks what is left anyway."
                                        }
                                        .into(),
                                        done: 3,
                                        total: None,
                                        grace_wait_secs: Some(0),
                                    },
                                });
                                sink.send(ClientEvent::Reply {
                                    call,
                                    result: Ok(Answer::RunUser(RunUserResult {
                                        exit_code: Some(0),
                                        outcome: RunOutcome::Success,
                                        pending_reboot: false,
                                    })),
                                });
                            });
                        return match spawned {
                            Ok(_) => None,
                            Err(e) => Some(Err(ClientError::NotAvailable(e.to_string()))),
                        };
                    }
                    None => Ok(Answer::RunUser(RunUserResult {
                        exit_code: Some(0),
                        outcome: RunOutcome::Success,
                        pending_reboot: false,
                    })),
                }
            }
            StdioCall::UninstallStopWait(_) => {
                let stopped = self.grace.request_stop();
                Ok(Answer::StopWait(StopWaitResult { stopped }))
            }
            StdioCall::UninstallRoute(_) | StdioCall::UninstallRunUser(_) => {
                Err(ClientError::NotAvailable(NOT_LIVE.into()))
            }
            // M4: made-up packs for the Settings card "Knowledge packs" (`kb.list`).
            StdioCall::KbList(_) => Ok(Answer::KbList(sample_packs())),
        })
    }
}

/// UI-LEVEL, for the walk: the level refusal the sample's medium-route program answers
/// `uninstall.run_user` with, as the real engine's level rule would; `None` runs it.
static LEVEL_REFUSAL: std::sync::Mutex<Option<LevelRefusal>> = std::sync::Mutex::new(None);

/// Sets what the sample's medium-route `uninstall.run_user` answers (UI-LEVEL, the walk).
pub fn set_sample_level_refusal(refusal: Option<LevelRefusal>) {
    *LEVEL_REFUSAL.lock().unwrap_or_else(|e| e.into_inner()) = refusal;
}

/// For tests and the hidden walk: makes the next medium-route `uninstall.run_user` enter a
/// post-exit ARP grace wait until `uninstall.stop_wait` arrives.
static MEDIUM_ARP_WAIT: AtomicBool = AtomicBool::new(false);

/// Enables or disables the sample medium-route post-exit ARP grace wait for the next run.
pub fn set_sample_medium_arp_wait(wait: bool) {
    MEDIUM_ARP_WAIT.store(wait, Ordering::Relaxed);
}

fn sample_level_refusal() -> Option<LevelRefusal> {
    *LEVEL_REFUSAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// The sample's entry `id`, as its inventory holds it, for the sample broker (M4): whether it
/// registers an uninstall command (`uninstall.prepare` answers `no_command` for one that does
/// not, as the real broker will) and its install folder (a folder to force remove that is or
/// lies in it is refused as another program's). `None` for an id the sample does not list.
pub fn sample_entry(id: &ProgramId) -> Option<InventoryEntry> {
    serde_json::from_str::<InventoryDoc>(INVENTORY)
        .ok()?
        .entries
        .into_iter()
        .find(|e| e.program_id == *id)
}

/// The sample's programs Purge has no record of yet (M4 F3), by the key name of their id: the
/// fingerprint-store probe finds none for them, and the sample broker records them on "Record
/// now". The removed `slack` can no longer be recorded, so its row says Purge has no record.
const UNRECORDED: [&str; 5] = [
    "Docker Desktop",
    "Paint.NET",
    "Zoom",
    "{E7F8A9B0-C1D2-4E3F-A4B5-C6D7E8F9A0B1}",
    "slack",
];

/// Whether the sample has a made-up record of `id` (M4 F3): the probe of `--sample` in place of
/// `fingerprint::may_have_record`, and what the sample broker's `leftovers.stored` lists. Every
/// sample program has one except the few of [`UNRECORDED`].
pub fn sample_has_record(id: &ProgramId) -> bool {
    let text = id.to_string();
    let key = text.rsplit('|').next().unwrap_or(&text);
    !UNRECORDED.contains(&key)
}

/// M5-UI: the key name of the sample's one program whose uninstaller runs at the user's level
/// (medium route): a per-user NSIS install, so the sample broker watches it through
/// `uninstall.watch` and its leftovers include what the watch saw.
pub const MEDIUM_SAMPLE: &str = "Obsidian";

/// Whether `id` is [`MEDIUM_SAMPLE`]: the sample broker says `route: medium` for it and the sample
/// engine routes and "runs" it.
pub fn sample_medium(id: &ProgramId) -> bool {
    id.hive_sid() == Some(SAMPLE_SID) && id.key_name() == MEDIUM_SAMPLE
}

/// The sample's programs removed outside Purge, as `inventory.changes` lists them.
pub fn sample_removed() -> Vec<ProgramRef> {
    vec![
        removed(&format!("HKU:{SAMPLE_SID}|64|Notion"), "Notion"),
        removed(&format!("HKU:{SAMPLE_SID}|64|slack"), "Slack"),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The sample's knowledge packs: two of the first packs of docs/M4_PLAN.md F6, as `kb.list`
/// answers them.
pub fn sample_packs() -> KbList {
    let pack = |id: &str, title: &str, programs: &[&str]| KbPackInfo {
        id: id.to_owned(),
        version: 1,
        title: title.to_owned(),
        programs: programs.iter().map(|p| (*p).to_owned()).collect(),
    };
    KbList {
        packs: vec![
            pack(
                "mozilla",
                "Mozilla Firefox and Thunderbird",
                &[
                    "Mozilla Firefox",
                    "Mozilla Thunderbird",
                    "Mozilla Maintenance Service",
                ],
            ),
            pack(
                "vscode",
                "Visual Studio Code",
                &[
                    "Microsoft Visual Studio Code",
                    "Visual Studio Code Insiders",
                ],
            ),
        ],
    }
}

fn removed(id: &str, name: &str) -> Option<ProgramRef> {
    Some(ProgramRef {
        program_id: id.parse().ok()?,
        name: name.into(),
    })
}

/// A round dot in a colour of the program id's hash (the C# `hash * 31 + c` over UTF-16 units),
/// transparent outside.
fn dot(id: &str, px: u16) -> Vec<u8> {
    let mut hash: i32 = 17;
    for c in id.encode_utf16() {
        hash = hash.wrapping_mul(31).wrapping_add(i32::from(c));
    }
    let h = hash as u32;
    let (b, g, r) = (h as u8, (h >> 8) as u8, (h >> 16) as u8);
    let px = usize::from(px);
    let mid = (px as f64 - 1.0) / 2.0;
    let mut bgra = vec![0u8; px * px * 4];
    for y in 0..px {
        for x in 0..px {
            let (dx, dy) = (x as f64 - mid, y as f64 - mid);
            let inside = dx * dx + dy * dy <= mid * mid;
            let at = (y * px + x) * 4;
            bgra[at..at + 4].copy_from_slice(&[b, g, r, if inside { 255 } else { 0 }]);
        }
    }
    bgra
}

/// As `row_of` in `bins/purge-engine/src/stdio.rs`.
fn row_of(entry: &InventoryEntry) -> ProgramRow {
    ProgramRow {
        program_id: entry.program_id.clone(),
        name: entry.display_name.clone(),
        publisher: entry.publisher.clone(),
        version: entry.version.clone(),
        scope: entry.scope,
        size_bytes: None,
        install_time: entry.install_time_evidence.iter().map(|e| e.time).min(),
    }
}

/// As `details_of` in `bins/purge-engine/src/stdio.rs`.
fn details_of(entry: &InventoryEntry) -> ProgramDetails {
    ProgramDetails {
        row: row_of(entry),
        installer: entry.installer_kind,
        writable_by: entry.writable_by,
        install_location: entry.install_location.clone(),
        uninstall_command: entry.uninstall_string.clone(),
        quiet_uninstall_command: entry.quiet_uninstall_string.clone(),
        product_code: entry.product_code.clone(),
    }
}

/// As `patch_of` in `bins/purge-engine/src/stdio.rs`, with no AppX package list.
fn patch_of(entry: &InventoryEntry) -> ProgramPatch {
    let appx = entry
        .install_location
        .as_deref()
        .is_some_and(|l| l.to_ascii_lowercase().contains("\\windowsapps\\"));
    ProgramPatch {
        program_id: entry.program_id.clone(),
        installer: Some(entry.installer_kind),
        product_code: entry.product_code.clone(),
        bundle: (entry.installer_kind == InstallerKind::Burn).then(|| entry.program_id.clone()),
        appx: appx.then_some(true),
        system_component: entry.flags.system_component.then_some(true),
        unnamed: (!entry.flags.has_display_name).then_some(true),
        parent_key: entry.flags.parent_key.clone(),
    }
}

impl Engine for SampleEngine {
    fn is_live(&self) -> bool {
        false
    }

    fn can_change_pc(&self) -> bool {
        false
    }

    fn request(&self, request: StdioCall) -> CallId {
        let call = CallId::next();
        if let Some(result) = self.answer(call, &request) {
            self.sink.send(ClientEvent::Reply { call, result });
        }
        call
    }

    /// Every answer is already given.
    fn cancel(&self, _: CallId) {}

    fn closed_reason(&self) -> Option<String> {
        None
    }

    fn close(&self) {}
}

/// The sample assistant sees only two synthetic places. The sample broker supplies the scan
/// revision and the real references of its made-up rows; those references stay in the UI.
pub fn agent_view(
    scan: purge_rpc::methods::ScanId,
    rev: u32,
    program: &str,
    omitted: usize,
    first: &purge_rpc::methods::CandidateRow,
    second: &purge_rpc::methods::CandidateRow,
) -> Result<purge_rpc::assist::AgentViewResult, crate::ClientError> {
    let item = |id, name, row: &purge_rpc::methods::CandidateRow| {
        serde_json::json!({
            "id": id, "kind": "path",
            "place": {"base": "%LOCALAPPDATA%", "rest": [{"text": name}]},
            "band": row.band, "category": row.category, "harm": "Low",
            "size_step": "unknown", "age_step": "unknown", "evidence": [], "blockers": [],
            "ticked_by_default": row.preselected
        })
    };
    serde_json::from_value(serde_json::json!({
        "view": {
            "schema": "purge.agent-view/1", "scan_id": scan, "rev": rev,
            "app": {"name": {"text": program}, "installer": "Inno"},
            "items": [item("i1", format!("{program} Settings"), first), item("i2", format!("{program} Data"), second)],
            "kept": [], "omitted": omitted
        },
        "refs": [first.candidate_id, second.candidate_id]
    }))
    .map_err(|e| crate::ClientError::BadReply(format!("sample assistant view: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use purge_rpc::methods::{
        IconsParams, NoParams, NonEmpty, ProgramParams, ProgramsParams, RunUserParams,
    };
    use std::sync::mpsc;

    #[test]
    fn the_sample_records_most_programs_and_one_removed_one() {
        let removed = sample_removed();
        assert_eq!(removed.len(), 2);
        assert!(sample_has_record(&removed[0].program_id), "Notion");
        assert!(!sample_has_record(&removed[1].program_id), "Slack");
        let entries: InventoryDoc = serde_json::from_str(INVENTORY).expect("the sample");
        let without = entries
            .entries
            .iter()
            .filter(|e| !sample_has_record(&e.program_id))
            .count();
        assert_eq!(
            without,
            UNRECORDED.len() - 1,
            "every name but slack is listed"
        );
    }

    fn engine(rows: usize) -> (SampleEngine, mpsc::Receiver<ClientEvent>) {
        let (tx, rx) = mpsc::channel();
        let sink = Sink::new(tx, std::sync::Arc::new(|| {}));
        (SampleEngine::new(sink).with_bench_rows(rows), rx)
    }

    fn reply(rx: &mpsc::Receiver<ClientEvent>, want: CallId) -> Result<Answer, ClientError> {
        loop {
            match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                ClientEvent::Reply { call, result } if call == want => return result,
                _ => {}
            }
        }
    }

    #[test]
    fn the_sample_reads_whole() {
        let doc: InventoryDoc = serde_json::from_str(INVENTORY).unwrap();
        assert_eq!(doc.entries.len(), 32);
        let sizes: HashMap<String, u64> = serde_json::from_str(SIZES).unwrap();
        assert!(sizes.keys().all(|k| k.parse::<ProgramId>().is_ok()));
    }

    #[test]
    fn list_get_sizes_icons_and_changes() {
        let (e, rx) = engine(0);
        assert!(!e.is_live() && !e.can_change_pc());
        let call = e.request(StdioCall::ProgramsList(NoParams {}));
        let Ok(Answer::Programs(list)) = reply(&rx, call) else {
            panic!()
        };
        assert_eq!(list.rows.len(), 32);
        assert_eq!(list.patches.len(), 32);
        let git: ProgramId = "HKLM|64|Git_is1".parse().unwrap();
        let row = list.rows.iter().find(|r| r.program_id == git).unwrap();
        assert_eq!(row.name, "Git");
        assert_eq!(
            row.install_time,
            Some(purge_model::FileTime(134369280000000000))
        );

        let call = e.request(StdioCall::ProgramsGet(ProgramParams {
            program_id: git.clone(),
        }));
        let Ok(Answer::Program(Some(details))) = reply(&rx, call) else {
            panic!()
        };
        assert_eq!(details.installer, InstallerKind::Inno);
        let call = e.request(StdioCall::ProgramsGet(ProgramParams {
            program_id: "HKLM|64|Nope".parse().unwrap(),
        }));
        assert_eq!(reply(&rx, call), Ok(Answer::Program(None)));

        let ids = NonEmpty::new(vec![git.clone(), "HKLM|64|Nope".parse().unwrap()]).unwrap();
        let call = e.request(StdioCall::ProgramsSizes(ProgramsParams {
            program_ids: ids,
        }));
        match rx.recv().unwrap() {
            ClientEvent::Sizes { call: c, sizes } => {
                assert_eq!(c, call);
                assert_eq!(sizes.len(), 1);
                assert_eq!(sizes[0].bytes, Some(358612992));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(reply(&rx, call), Ok(Answer::Done));

        let ids = NonEmpty::new(vec![git]).unwrap();
        let call = e.request(StdioCall::ProgramsIcons(IconsParams {
            program_ids: ids,
            px: 16,
        }));
        match rx.recv().unwrap() {
            ClientEvent::Icons { icons, .. } => {
                let bgra = icons[0].bgra.as_ref().unwrap();
                assert_eq!(bgra.len(), 16 * 16 * 4);
                assert_eq!(bgra[3], 0, "a corner is outside the dot");
                assert_eq!(bgra[(8 * 16 + 8) * 4 + 3], 255, "the middle is inside");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(reply(&rx, call), Ok(Answer::Done));

        let call = e.request(StdioCall::InventoryChanges(NoParams {}));
        let Ok(Answer::InventoryChanges(changes)) = reply(&rx, call) else {
            panic!()
        };
        let names: Vec<_> = changes
            .disappeared
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(names, ["Notion", "Slack"]);
    }

    /// M4: the sample broker reads an entry's command and folder from the sample's inventory.
    #[test]
    fn the_sample_entries_say_their_command_and_folder() {
        let id = |s: &str| s.parse::<ProgramId>().expect("a program id");
        let unnamed =
            sample_entry(&id("HKLM|32|{E7F8A9B0-C1D2-4E3F-A4B5-C6D7E8F9A0B1}")).expect("listed");
        assert!(unnamed.uninstall_string.is_none());
        let keepass = sample_entry(&id("HKLM|64|KeePassXC")).expect("listed");
        assert!(keepass.uninstall_string.is_some());
        assert!(keepass.install_location.is_some());
        assert!(sample_entry(&id("HKLM|64|NotListed")).is_none());
    }

    /// M4: the sample lists knowledge packs, so the Settings card can be built on `--sample`.
    #[test]
    fn the_sample_lists_knowledge_packs() {
        let (e, rx) = engine(0);
        let call = e.request(StdioCall::KbList(NoParams {}));
        let Ok(Answer::KbList(list)) = reply(&rx, call) else {
            panic!("a pack list")
        };
        assert_eq!(list, sample_packs());
        assert!(list.packs.iter().all(|p| !p.programs.is_empty()));
    }

    #[test]
    fn nothing_changes_the_pc() {
        let (e, rx) = engine(0);
        let call = e.request(StdioCall::UninstallRunUser(RunUserParams {
            program_id: "HKLM|64|Git_is1".parse().unwrap(),
            quiet: false,
        }));
        assert_eq!(
            reply(&rx, call),
            Err(ClientError::NotAvailable(NOT_LIVE.into()))
        );
    }

    #[test]
    fn the_bench_stub_repeats_rows_and_sends_no_icons() {
        let (e, rx) = engine(100);
        let call = e.request(StdioCall::ProgramsList(NoParams {}));
        let Ok(Answer::Programs(list)) = reply(&rx, call) else {
            panic!()
        };
        assert_eq!(list.rows.len(), 100);
        let mut ids: Vec<_> = list.rows.iter().map(|r| r.program_id.to_string()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 100);
        let ids = NonEmpty::new(vec![list.rows[0].program_id.clone()]).unwrap();
        let call = e.request(StdioCall::ProgramsIcons(IconsParams {
            program_ids: ids,
            px: 16,
        }));
        assert!(
            matches!(rx.recv().unwrap(), ClientEvent::Reply { call: c, result: Ok(Answer::Done) } if c == call)
        );
    }

    #[test]
    fn m4_sample_engine_honours_stop_wait_during_medium_grace() {
        let (e, rx) = engine(0);
        // Idle stop_wait answers stopped: false.
        let idle_call = e.request(StdioCall::UninstallStopWait(NoParams {}));
        assert_eq!(
            reply(&rx, idle_call),
            Ok(Answer::StopWait(StopWaitResult { stopped: false }))
        );

        let medium_id = ProgramId::user(SAMPLE_SID, purge_model::View::K64, MEDIUM_SAMPLE).unwrap();
        set_sample_medium_arp_wait(true);
        let run_call = e.request(StdioCall::UninstallRunUser(RunUserParams {
            program_id: medium_id,
            quiet: false,
        }));

        // Wait for grace_wait_secs == Some(180).
        let mut saw_grace = false;
        for _ in 0..8 {
            match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
                ClientEvent::Progress { call, progress }
                    if call == run_call && progress.grace_wait_secs == Some(180) =>
                {
                    saw_grace = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(saw_grace, "expected medium sample grace wait");

        // Send stop_wait while in grace -> stopped: true, run finishes promptly.
        let stop_call = e.request(StdioCall::UninstallStopWait(NoParams {}));
        let mut stop_reply = None;
        let mut run_reply = None;
        for _ in 0..8 {
            match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
                ClientEvent::Reply { call, result } if call == stop_call => {
                    stop_reply = Some(result);
                }
                ClientEvent::Reply { call, result } if call == run_call => {
                    run_reply = Some(result);
                }
                _ => {}
            }
            if stop_reply.is_some() && run_reply.is_some() {
                break;
            }
        }
        assert_eq!(
            stop_reply.unwrap(),
            Ok(Answer::StopWait(StopWaitResult { stopped: true }))
        );
        assert!(matches!(
            run_reply.unwrap(),
            Ok(Answer::RunUser(RunUserResult {
                outcome: RunOutcome::Success,
                ..
            }))
        ));
    }
}
