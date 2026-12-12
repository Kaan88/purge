//! The ports of `LeftoversPageTests` and the model parts of `LeftoversBrokerTests`: paging, the
//! tick rules, re-ticking by candidate id after a re-scan, `plan_refused`, the waiting state
//! (`consent.shown`), the result outcomes, a broker that dies mid-execute, "delete after", "Put back
//! all" over an ended link, and the params each call carries. The real broker and UAC are VM tests.

use std::collections::{HashSet, VecDeque};

use purge_model::exec::journal::UndoConflict;
use purge_model::exec::op::{OpId, OutcomeCounts};
use purge_model::exec::session::{Locker, RestorePointOutcome, SessionId};
use purge_model::{Band, Category, ProgramId, ScanMode};
use purge_rpc::error::{ErrorData, Outcome, Refusal};
use purge_rpc::frame::RequestId;
use purge_rpc::methods::{
    AttentionItem, AttentionReason, BaselineChanged, CandidateRef, CandidateRow, CandidatesPage,
    ConfirmCode, ConflictRow, ConsentShown, DeleteAfter, DeleteAfterOutcome, ExecResult,
    Explanation, HeldItem, ItemKind, LeftoversScanParams, OutcomeResult, PlanCreateParams,
    PlanCreated, Progress, RestorePoint, ScanId, ScanResult, UndoResult, UninstallSessionId,
};

use super::*;
use crate::broker_link::{BrokerLaunch, CallError};

const SESSION: &str = "20251115T101502Z-9f3a6c1d2b7e4a50";

fn session() -> SessionId {
    SESSION.parse().expect("a session id")
}

fn id(n: u64) -> CandidateRef {
    CandidateRef::from_bits(n)
}

fn code(text: &str) -> ConfirmCode {
    text.parse().expect("a code")
}

fn program(id: &str) -> ProgramId {
    serde_json::from_value(serde_json::json!(id)).expect("a program id")
}

fn row(n: u64, band: Band, category: Category, kind: ItemKind, pre: bool) -> CandidateRow {
    CandidateRow {
        candidate_id: id(n),
        band,
        kind,
        category,
        display_name: format!(r"C:\Users\tester\AppData\Local\Leftover\{n}"),
        owner_program: None,
        size_bytes: Some(1024),
        warnings: Vec::new(),
        preselected: pre,
    }
}

fn safe(n: u64, pre: bool) -> CandidateRow {
    row(n, Band::Safe, Category::AppFiles, ItemKind::File, pre)
}

fn plan(code_text: &str, attention: Vec<AttentionItem>) -> PlanCreated {
    let mut plan: PlanCreated = serde_json::from_str(include_str!(
        "../../../purge-rpc/fixtures/pipe.plan.create.result.json"
    ))
    .expect("the plan fixture");
    plan.code = code(code_text);
    plan.attention = attention;
    plan
}

fn complete(done: u32, vanished: u32) -> ExecResult {
    ExecResult {
        outcome: Outcome::Complete,
        session: session(),
        counts: OutcomeCounts {
            done,
            vanished,
            ..OutcomeCounts::default()
        },
        held: Vec::new(),
        restore_point: RestorePointOutcome::NotRequested,
        locker_actions: Vec::new(),
        timings: None,
        delete_after: None,
    }
}

fn deleted(outcome: DeleteAfterOutcome, purged: u32, kept: u32) -> ExecResult {
    let mut result = complete(1, 0);
    result.delete_after = Some(DeleteAfter {
        outcome,
        purged,
        kept,
    });
    result
}

#[test]
fn delete_failure_reports_outcomes_without_promising_recovery() {
    for outcome in [DeleteAfterOutcome::Partial, DeleteAfterOutcome::Failed] {
        let result = text::describe_delete_after(
            Some(&DeleteAfter {
                outcome,
                purged: 1,
                kept: 1,
            }),
            false,
        );
        assert!(
            result.contains("1") && result.contains("History"),
            "{result}"
        );
        assert!(
            !result.contains("safe") && !result.contains("can be put back"),
            "{result}"
        );
    }
}

#[test]
fn failed_delete_does_not_promise_recovery() {
    let line = text::describe_delete_after(
        Some(&DeleteAfter {
            outcome: DeleteAfterOutcome::Failed,
            purged: 0,
            kept: 1,
        }),
        false,
    );
    assert!(line.contains("History"), "{line}");
    assert!(
        !line.contains("safe") && !line.contains("can be put back"),
        "{line}"
    );
}

#[test]
fn failed_delete_reports_the_failure_before_what_was_deleted() {
    let line = |outcome, purged, kept| {
        text::describe_delete_after(
            Some(&DeleteAfter {
                outcome,
                purged,
                kept,
            }),
            false,
        )
    };
    // Failed means no item was fully deleted; a walk that stopped part-way may have removed some
    // files, so the line never says nothing was deleted.
    assert_eq!(
        line(DeleteAfterOutcome::Failed, 0, 1),
        "The delete did not complete, and no item was fully deleted. Some files may already be gone; see History for each item's outcome."
    );
    assert_eq!(
        line(DeleteAfterOutcome::Failed, 1, 1),
        "The delete did not complete. 1 item deleted for good; files of the others may already be gone. See History for each item's outcome."
    );
    assert_eq!(
        line(DeleteAfterOutcome::Failed, 3, 2),
        "The delete did not complete. 3 items deleted for good; files of the others may already be gone. See History for each item's outcome."
    );
    // Partial: what was kept is "not fully deleted", with its own noun and verb.
    assert_eq!(
        line(DeleteAfterOutcome::Partial, 2, 1),
        "Finished deleting 2 items for good. See History for each item's outcome; 1 item was not fully deleted."
    );
    assert_eq!(
        line(DeleteAfterOutcome::Partial, 1, 3),
        "Finished deleting 1 item for good. See History for each item's outcome; 3 items were not fully deleted."
    );
    for outcome in [DeleteAfterOutcome::Partial, DeleteAfterOutcome::Failed] {
        let said = line(outcome, 0, 2);
        assert!(!said.contains("Nothing was deleted"), "{said}");
        assert!(!said.contains(" not deleted"), "{said}");
    }
}

#[test]
fn vanished_only_result_is_not_undoable_or_described_as_moved() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| Ok(complete(0, 1)));
    let mut model = scanned_default(&mut broker);
    moved(&mut broker, &mut model);
    assert!(!model.can_undo());
    assert!(!model.result_title().unwrap().contains("Moved"));
    assert!(model.result_detail().unwrap().contains("1 already gone"));
}

#[test]
fn review_regression_deleted_only_mentions_other_changes_when_they_exist() {
    for (done, should_mention) in [(1, false), (2, true)] {
        let mut broker = Broker::with_rows(vec![safe(1, true)]);
        broker.execute = Box::new(move || {
            let mut r = deleted(DeleteAfterOutcome::Deleted, 1, 0);
            r.counts.done = done;
            Ok(r)
        });
        let mut model = scanned_default(&mut broker);
        model.set_delete_after(true);
        moved(&mut broker, &mut model);
        assert_eq!(
            model
                .delete_after_result()
                .unwrap()
                .contains("Registry and other changes"),
            should_mention
        );
    }
}

#[test]
fn review_regression_result_title_reflects_failed_delete_and_no_completed_work() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| Ok(deleted(DeleteAfterOutcome::Failed, 0, 1)));
    let mut model = scanned_default(&mut broker);
    model.set_delete_after(true);
    moved(&mut broker, &mut model);
    assert_eq!(model.result_title(), Some("Cleanup partly finished"));

    let mut none = complete(0, 0);
    none.outcome = Outcome::Partial;
    model.build_result(&none);
    assert_eq!(model.result_title(), Some("Cleanup did not finish"));
    let mut failed = deleted(DeleteAfterOutcome::Failed, 0, 1);
    failed.counts.done = 0;
    model.build_result(&failed);
    assert_eq!(model.result_title(), Some("Cleanup did not finish"));
}

fn undo_complete() -> UndoResult {
    UndoResult {
        outcome: Outcome::Complete,
        conflicts: Vec::new(),
        alerts: Vec::new(),
    }
}

fn retried() -> OutcomeResult {
    OutcomeResult {
        outcome: Outcome::Complete,
        alerts: Vec::new(),
        interrupted_lockers: Vec::new(),
    }
}

fn rpc(data: ErrorData, message: &str) -> CallError {
    CallError::rpc(data, message)
}

fn declined() -> CallError {
    rpc(ErrorData::ConsentDeclined, "cancelled")
}

type Answer<T> = Box<dyn FnMut() -> Result<T, CallError>>;

/// A broker played by the test: rows, plans and outcomes, one scripted answer per method. It answers
/// every call the model sends, in order, until the model sends none.
struct Broker {
    rows: Vec<CandidateRow>,
    page_calls: Vec<(u32, u16)>,
    scan_calls: usize,
    scans: Vec<LeftoversScanParams>,
    create_plan_calls: usize,
    create_plan: Answer<PlanCreated>,
    execute: Answer<ExecResult>,
    execute_calls: usize,
    delete_calls: usize,
    last_restore_point: Option<RestorePoint>,
    /// `undo.run` per broker generation: 0 the first, 1 the one a relaunch started.
    undo_calls: [usize; 2],
    undo: [Answer<UndoResult>; 2],
    /// `journal.retry_held` per broker generation, as for `undo.run`.
    retry_calls: [usize; 2],
    retry: [Answer<OutcomeResult>; 2],
    /// Whether `journal.retry_held` finds held items and so shows its prompt first.
    retry_prompts: bool,
    foreground: [usize; 2],
    relaunch: Box<dyn FnMut() -> BrokerLaunch>,
    launches: usize,
    generation: usize,
}

impl Broker {
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            page_calls: Vec::new(),
            scan_calls: 0,
            scans: Vec::new(),
            create_plan_calls: 0,
            create_plan: Box::new(|| Ok(plan("A1B2-C3D4", Vec::new()))),
            execute: Box::new(|| Ok(complete(1, 0))),
            execute_calls: 0,
            delete_calls: 0,
            last_restore_point: None,
            undo_calls: [0; 2],
            undo: [
                Box::new(|| Ok(undo_complete())),
                Box::new(|| Ok(undo_complete())),
            ],
            retry_calls: [0; 2],
            retry: [Box::new(|| Ok(retried())), Box::new(|| Ok(retried()))],
            retry_prompts: true,
            foreground: [0; 2],
            relaunch: Box::new(BrokerLaunch::started),
            launches: 0,
            generation: 0,
        }
    }

    fn with_rows(rows: Vec<CandidateRow>) -> Self {
        let mut broker = Self::new();
        broker.rows = rows;
        broker
    }

    /// Answers `calls` and every call they lead to.
    fn run(&mut self, model: &mut LeftoversModel, calls: Vec<LeftoversCall>) {
        let mut queue: VecDeque<LeftoversCall> = calls.into();
        while let Some(call) = queue.pop_front() {
            let next = self.answer(model, call);
            queue.extend(next);
        }
    }

    fn answer(&mut self, model: &mut LeftoversModel, call: LeftoversCall) -> Vec<LeftoversCall> {
        match call {
            LeftoversCall::Scan(params) => {
                self.scan_calls += 1;
                let forced = match &params {
                    LeftoversScanParams::Session(p) => p.forced,
                    LeftoversScanParams::Stored(_) | LeftoversScanParams::Path(_) => true,
                };
                self.scans.push(params);
                model.on_scan(Ok(scan_result(forced)))
            }
            LeftoversCall::Candidates(params) => {
                self.page_calls.push((params.offset, params.limit.get()));
                let items = self
                    .rows
                    .iter()
                    .skip(params.offset as usize)
                    .take(usize::from(params.limit.get()))
                    .cloned()
                    .collect();
                model.on_candidates(Ok(CandidatesPage {
                    total: self.rows.len() as u32,
                    offset: params.offset,
                    items,
                }))
            }
            LeftoversCall::Explain(params) => {
                model.on_explain(
                    &params.candidate_id,
                    Ok(Explanation {
                        candidate_id: params.candidate_id,
                        evidence: vec![
                            "Inside Mozilla's install folder".into(),
                            "Not on clean Windows 11".into(),
                        ],
                        blockers: Vec::new(),
                    }),
                );
                Vec::new()
            }
            LeftoversCall::CreatePlan(PlanCreateParams::Selected(_)) => {
                self.create_plan_calls += 1;
                let answer = (self.create_plan)();
                model.on_plan_created(answer)
            }
            LeftoversCall::CreatePlan(PlanCreateParams::Preselected(_)) => {
                panic!("the page always sends its selection")
            }
            LeftoversCall::Execute(params) => {
                if params.delete_after {
                    self.delete_calls += 1;
                } else {
                    self.execute_calls += 1;
                }
                self.last_restore_point = Some(params.restore_point);
                let answer = (self.execute)();
                model.on_executed(answer);
                Vec::new()
            }
            LeftoversCall::Undo(params) => {
                assert_eq!(params.session, session());
                assert!(params.item_ids.is_none(), "Put back all names no item");
                self.undo_calls[self.generation] += 1;
                let answer = (self.undo[self.generation])();
                model.on_undone(answer)
            }
            LeftoversCall::RetryHeld(_) => {
                self.retry_calls[self.generation] += 1;
                let answer = (self.retry[self.generation])();
                if self.retry_prompts && answer.is_ok() {
                    shown(model, 3);
                }
                model.on_retried(answer)
            }
            LeftoversCall::AllowForeground => {
                self.foreground[self.generation] += 1;
                Vec::new()
            }
            LeftoversCall::Relaunch => {
                self.launches += 1;
                let launch = (self.relaunch)();
                if launch.started {
                    self.generation = 1;
                }
                model.on_relaunch(launch)
            }
            LeftoversCall::OpenHistory => Vec::new(),
        }
    }
}

fn scan_result(forced: bool) -> ScanResult {
    let mut scan: ScanResult = serde_json::from_str(
        r#"{"scan_id":"s-0000000000000001","mode":"post","counts":{"safe":1,"likely":0,"weak":0,"blocked":0,"preselected":1},"baseline_trust":"Exact","warnings":[]}"#,
    )
    .expect("a scan result");
    if forced {
        scan.mode = ScanMode::Forced;
    }
    scan
}

#[test]
fn session_scan_sets_program_identity_and_rescan_preserves_it() {
    let mut model = LeftoversModel::new(LeftoversOptions::default());
    let program_id = program("HKLM|64|SessionApp");
    let _ = model.scan_target(ScanTarget::Session(uninstall_session()), false);
    assert_eq!(model.program_id(), None);
    let mut scan = scan_result(false);
    scan.program_id = Some(program_id.clone());
    let _ = model.on_scan(Ok(scan));
    assert_eq!(model.program_id(), Some(&program_id));
    let _ = model.on_candidates(Ok(CandidatesPage {
        total: 0,
        offset: 0,
        items: Vec::new(),
    }));
    assert!(matches!(
        model.rescan().as_slice(),
        [LeftoversCall::Scan(LeftoversScanParams::Session(_))]
    ));
    let mut scan = scan_result(false);
    scan.program_id = None;
    let _ = model.on_scan(Ok(scan));
    assert_eq!(model.program_id(), Some(&program_id));
}

fn uninstall_session() -> UninstallSessionId {
    "u-0000000000000001".parse().expect("an uninstall session")
}

/// A page that scanned `broker`'s rows (a post scan unless `forced`).
fn scanned(broker: &mut Broker, options: LeftoversOptions, forced: bool) -> LeftoversModel {
    let mut model = LeftoversModel::new(options);
    let calls = model.scan_target(ScanTarget::Session(uninstall_session()), forced);
    broker.run(&mut model, calls);
    model
}

fn scanned_default(broker: &mut Broker) -> LeftoversModel {
    scanned(broker, LeftoversOptions::default(), false)
}

fn checked(model: &LeftoversModel, n: u64) -> bool {
    model.item(&id(n)).expect("the item").checked
}

fn moved(broker: &mut Broker, model: &mut LeftoversModel) {
    let calls = model.move_items(RestorePoint::HighRisk);
    broker.run(model, calls);
}

fn shown(model: &mut LeftoversModel, n: u32) {
    model.on_consent_shown(&ConsentShown {
        request: RequestId(1),
        code: code(match n {
            1 => "A1B2-C3D4",
            2 => "E5F6-A7B8",
            _ => "ABCD-EF01",
        }),
        ui: Default::default(),
    });
}

#[test]
fn paging_reads_every_page_in_order() {
    let mut broker = Broker::with_rows((0..2_000).map(|i| safe(i, true)).collect());
    let model = scanned_default(&mut broker);

    assert_eq!(model.phase(), LeftoversPhase::Review);
    assert_eq!(model.items().len(), 2_000);
    assert_eq!(broker.page_calls.len(), 4);
    assert!(broker.page_calls.iter().all(|c| c.1 == CANDIDATE_PAGE_SIZE));
    assert_eq!(
        broker.page_calls.iter().map(|c| c.0).collect::<Vec<_>>(),
        [0, 500, 1000, 1500]
    );
    assert!(model.can_move());
}

/// A stand-in for the Programs model's `RegistryLabel::describe`: only the wiring is tested here
/// (the path, kind and SID reach it; its title and location are what the row shows).
fn describe(path: &str, kind: ItemKind, sid: Option<&str>) -> Option<ItemLabel> {
    if kind != ItemKind::RegistryKey {
        return None;
    }
    let rest = path.strip_prefix(r"HKU\")?;
    let (owner, _) = rest.split_once('\\')?;
    let scope = if Some(owner) == sid {
        "Your account"
    } else {
        "Another account"
    };
    Some(ItemLabel {
        title: "Settings of Mozilla Firefox".into(),
        location: format!("{scope} › Software"),
    })
}

#[test]
fn registry_rows_get_a_readable_label_and_keep_the_raw_path() {
    const SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    let raw = format!(r"HKU\{SID}\Software\Mozilla\Firefox");
    let mut key = row(
        1,
        Band::Safe,
        Category::Registration,
        ItemKind::RegistryKey,
        true,
    );
    key.display_name = raw.clone();
    let mut broker = Broker::with_rows(vec![key, safe(2, true)]);
    let options = LeftoversOptions {
        current_user_sid: Some(SID.into()),
        describe_label: Some(describe),
        ..LeftoversOptions::default()
    };
    let model = scanned(&mut broker, options.clone(), false);

    let key = model.item(&id(1)).expect("the key");
    assert_eq!(key.display_name, raw);
    assert_eq!(key.title(), "Settings of Mozilla Firefox");
    assert_eq!(key.location(), "Your account › Software");

    // A file row has no label: the raw path stays its main line.
    let file = model.item(&id(2)).expect("the file");
    assert!(file.label.is_none());
    assert_eq!(file.title(), file.display_name);
    assert_eq!(file.location(), "");

    // Without the user's SID the same key belongs to "another account".
    let other = scanned(
        &mut broker,
        LeftoversOptions {
            current_user_sid: None,
            ..options
        },
        false,
    );
    assert_eq!(
        other.item(&id(1)).expect("the key").location(),
        "Another account › Software"
    );
    // The row shows the label and keeps the raw path as its tooltip.
    let index = other
        .items()
        .iter()
        .position(|i| i.candidate_id == id(1))
        .expect("index");
    let drawn = other.item_row(index).expect("the row");
    assert!(drawn.labelled);
    assert_eq!(drawn.raw_tip.as_deref(), Some(raw.as_str()));
}

#[test]
fn the_bench_fixture_has_the_asked_count_unique_ids_and_every_group_of_the_sample() {
    let mut model = LeftoversModel::offline(LeftoversOptions::default());
    model.load_sample("Mozilla Firefox", 2_000);

    assert_eq!(model.phase(), LeftoversPhase::Review);
    assert_eq!(model.items().len(), 2_000);
    let ids: HashSet<_> = model.items().iter().map(|i| i.candidate_id).collect();
    assert_eq!(ids.len(), 2_000);
    let names: HashSet<_> = model
        .items()
        .iter()
        .map(|i| i.display_name.clone())
        .collect();
    assert_eq!(names.len(), 2_000);

    let mut sample = LeftoversModel::offline(LeftoversOptions::default());
    sample.load_sample("Mozilla Firefox", 0);
    let group_names = |m: &LeftoversModel| {
        m.groups()
            .iter()
            .map(|g| g.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(group_names(&sample), group_names(&model));
    // The sample's one Protected item in ten stays one in ten.
    assert_eq!(
        model.items().iter().filter(|i| i.is_protected()).count(),
        200
    );
    // count 0 is the 10-item sample.
    assert_eq!(sample.items().len(), 10);
    // Nothing can be moved from the sample, and the page says so.
    assert!(!sample.footer().move_enabled);
    assert_eq!(sample.footer().hint, text::SAMPLE_HINT);
    assert!(
        sample
            .bars(None, None)
            .iter()
            .any(|b| b.title == text::BAR_SAMPLE_TITLE)
    );
}

#[test]
fn a_forced_scan_preselects_nothing() {
    let mut broker = Broker::with_rows(vec![safe(1, true), safe(2, true)]);
    let model = scanned(&mut broker, LeftoversOptions::default(), true);

    assert!(model.items().iter().all(|i| !i.checked));
    assert!(!model.can_move());
    assert_eq!(model.scan().expect("a scan").mode, ScanMode::Forced);
    assert!(
        model
            .bars(None, None)
            .iter()
            .any(|b| b.title == text::BAR_FORCED_TITLE)
    );
    // The scan asked for the forced mode.
    assert!(matches!(&broker.scans[0], LeftoversScanParams::Session(p) if p.forced));
}

/// M4-RPC: a row the broker marks `ReportOnly` (`scan::row` does for `Action::ReportOnly`) lands in
/// the Report-only section, unticked and not tickable, even when it claims to be preselected.
#[test]
fn a_report_only_row_mark_lands_in_the_report_only_section() {
    let mut report_only = row(2, Band::Likely, Category::AppFiles, ItemKind::File, true);
    report_only.warnings.push(purge_rpc::methods::Warning {
        code: purge_rpc::methods::row_mark::REPORT_ONLY.into(),
        message: "Shown only: Purge does not remove this kind of item.".into(),
    });
    let mut broker = Broker::with_rows(vec![safe(1, true), report_only]);
    let mut model = scanned_default(&mut broker);
    let item = model.item(&id(2)).expect("the item");
    assert!(item.is_report_only());
    assert!(!item.selectable());
    assert!(!checked(&model, 2));
    assert!(checked(&model, 1));
    let section = model
        .groups()
        .iter()
        .find(|g| g.name == text::GROUP_REPORT_ONLY)
        .expect("the Report-only section");
    assert!(section.is_section);
    let in_section: Vec<CandidateRef> = section
        .items
        .iter()
        .map(|&i| model.items()[i].candidate_id)
        .collect();
    assert_eq!(in_section, [id(2)]);
    let files = model
        .groups()
        .iter()
        .find(|g| g.name == "Files & folders")
        .expect("the files group");
    assert!(
        files
            .items
            .iter()
            .all(|&i| model.items()[i].candidate_id != id(2))
    );
    model.set_checked(&id(2), true);
    assert!(!checked(&model, 2), "a report-only row takes no tick");
}

#[test]
fn group_box_ticks_every_eligible_row_and_never_a_protected_one() {
    let mut broker = Broker::with_rows(vec![
        row(1, Band::Safe, Category::AppFiles, ItemKind::File, true),
        row(2, Band::Likely, Category::AppFiles, ItemKind::File, false),
        row(3, Band::Likely, Category::UserData, ItemKind::File, false),
        row(4, Band::Blocked, Category::AppFiles, ItemKind::File, false),
    ]);
    let mut model = scanned_default(&mut broker);
    assert!(checked(&model, 1));
    assert!(!checked(&model, 2));
    assert!(!checked(&model, 3));
    assert!(!checked(&model, 4));

    // A Likely or user-data row needs its own tick; a Protected row can never be ticked.
    model.set_checked(&id(2), true);
    model.set_checked(&id(3), true);
    model.set_checked(&id(4), true);
    assert!(checked(&model, 2));
    assert!(checked(&model, 3));
    assert!(!checked(&model, 4));
    assert!(!model.item(&id(4)).expect("blocked").selectable());

    // Start over with one tick (mixed): the group box ticks every eligible row — Likely and
    // user data included (DESIGN_1_0 "Group header"; DECISIONS 2026-12-12) — and never the
    // Protected one.
    model.set_checked(&id(2), false);
    model.set_checked(&id(3), false);
    let group = model
        .groups()
        .iter()
        .position(|g| g.name == "Files & folders")
        .expect("the group");
    assert_eq!(model.group_header(group, 0).expect("header").checked, None);
    assert_eq!(model.toggle_group(group), GroupTick::Ticked);
    assert!(checked(&model, 1));
    assert!(checked(&model, 2));
    assert!(checked(&model, 3), "group box ticks user-data rows too");
    assert!(!checked(&model, 4));
    assert_eq!(
        model.group_header(group, 0).expect("header").checked,
        Some(true),
        "all eligible rows in the group are now ticked"
    );

    // Checked: a second click clears every eligible row.
    assert_eq!(model.toggle_group(group), GroupTick::Cleared);
    assert!(!checked(&model, 1));
    assert!(!checked(&model, 2));
    assert!(!checked(&model, 3));
    assert!(!checked(&model, 4));
    assert_eq!(
        model.group_header(group, 0).expect("header").checked,
        Some(false)
    );

    // Empty: a click ticks them all again; it works with the group collapsed too.
    model.toggle_expanded(group);
    assert_eq!(model.toggle_group(group), GroupTick::Ticked);
    assert!(checked(&model, 1) && checked(&model, 2) && checked(&model, 3) && !checked(&model, 4));
}

#[test]
fn a_likely_only_group_has_a_working_box_and_a_protected_one_says_why_not() {
    let mut broker = Broker::with_rows(vec![
        row(1, Band::Likely, Category::Privacy, ItemKind::File, false),
        row(2, Band::Blocked, Category::AppFiles, ItemKind::File, false),
    ]);
    let mut model = scanned_default(&mut broker);
    let g = model.group_named(text::GROUP_PRIVACY).expect("privacy");
    let head = model.group_header(g, 0).expect("header");
    assert!(head.tick_visible && head.tick_enabled && head.eligible == 1);
    assert_eq!(model.toggle_group(g), GroupTick::Ticked);
    assert!(checked(&model, 1));
    let p = model.group_named(text::GROUP_PROTECTED).expect("protected");
    let head = model.group_header(p, 0).expect("header");
    assert!(head.tick_visible, "the box stays, disabled");
    assert!(!head.tick_enabled);
    assert_eq!(head.tick_tip, Some("Protected items cannot be selected"));
    assert_eq!(model.toggle_group(p), GroupTick::Nothing);
    assert!(!checked(&model, 2));
}

#[test]
fn a_group_box_shows_hidden_weak_matches_first_and_ticks_nothing() {
    let mut broker = Broker::with_rows(vec![
        safe(1, true),
        row(2, Band::Weak, Category::AppFiles, ItemKind::File, false),
    ]);
    let mut model = scanned_default(&mut broker);
    let g = model.group_named(text::GROUP_FILES).expect("files");
    model.set_checked(&id(1), false);
    model.toggle_expanded(g);
    assert!(!model.show_weak());
    // The first click shows the hidden weak match, opens the group and adds nothing.
    assert_eq!(model.toggle_group(g), GroupTick::Revealed(1));
    assert!(
        model.weak_shown(g) && !model.show_weak(),
        "this group's only"
    );
    assert!(model.groups()[g].expanded);
    assert!(!checked(&model, 1) && !checked(&model, 2));
    assert_eq!(
        text::weak_revealed(1).0,
        "Weak match revealed",
        "the mockup's words"
    );
    // The next one includes it.
    assert_eq!(model.toggle_group(g), GroupTick::Ticked);
    assert!(checked(&model, 1) && checked(&model, 2));
}

#[test]
fn the_whole_scan_by_band_counts_hidden_weak_matches_and_unmeasured_files() {
    let mut weak = row(2, Band::Weak, Category::AppFiles, ItemKind::File, false);
    weak.size_bytes = Some(4096);
    let mut unmeasured = row(3, Band::Likely, Category::AppFiles, ItemKind::Folder, false);
    unmeasured.size_bytes = None;
    let mut key = row(
        4,
        Band::Safe,
        Category::AppFiles,
        ItemKind::RegistryKey,
        true,
    );
    key.size_bytes = None;
    let mut broker = Broker::with_rows(vec![
        safe(1, true),
        weak,
        unmeasured,
        key,
        row(5, Band::Blocked, Category::AppFiles, ItemKind::File, false),
    ]);
    let model = scanned_default(&mut broker);
    assert!(!model.show_weak(), "the weak match is hidden");
    let bands = model.scan_bands();
    let counts: Vec<_> = bands.parts.iter().map(|p| (p.look, p.count)).collect();
    assert_eq!(
        counts,
        [
            (Look::Safe, 2),
            (Look::Likely, 1),
            (Look::Weak, 1),
            (Look::Protected, 1)
        ]
    );
    assert_eq!(bands.count, 5);
    assert_eq!(bands.unmeasured, 1, "the registry key has no size to know");
    assert_eq!(bands.parts[2].bytes, 4096);
    assert!(
        bands
            .whole_text()
            .starts_with("Whole scan · 5 items · at least ")
    );
    assert!(bands.whole_text().ends_with(" · 1 unmeasured"));
    assert!(bands.said().starts_with("Whole scan by evidence band. "));
    // The group's cell meter is its share of the measured bytes.
    let g = model.group_named(text::GROUP_FILES).expect("files");
    let head = model.group_header(g, 1).expect("header");
    assert!(head.size_fraction > 0.0 && head.size_fraction <= 1.0);
}

#[test]
fn rescan_reapplies_ticks_by_candidate_id() {
    let mut broker = Broker::with_rows(vec![
        safe(1, false),
        safe(2, true),
        safe(3, false),
        safe(5, false),
        safe(6, true),
    ]);
    let mut model = scanned_default(&mut broker);
    assert!(checked(&model, 2));
    model.set_checked(&id(2), false);
    model.set_checked(&id(3), true);
    model.set_checked(&id(5), true);

    broker.rows = vec![safe(1, true), safe(3, true), safe(4, true), safe(6, false)];
    let calls = model.rescan();
    broker.run(&mut model, calls);

    assert!(checked(&model, 3));
    assert!(
        !checked(&model, 1),
        "a new scan's preselection does not override the old ticks"
    );
    assert!(!checked(&model, 4));
    let message = model.rescan_message().expect("a message");
    assert!(message.contains("1 new item"), "{message}");
    assert!(message.contains("2 gone (1 of them ticked)"), "{message}");
    assert_eq!(model.phase(), LeftoversPhase::Review);
    assert_eq!(broker.scan_calls, 2);

    assert!(checked(&model, 6));
    model.set_checked(&id(6), false);
    assert_eq!(
        model.unticked_reasons(model.item(&id(6)).expect("restored default tick")),
        [text::INITIALLY_TICKED]
    );
    model.set_checked(&id(3), false);
    for n in [1, 3, 4] {
        assert!(
            model
                .unticked_reasons(model.item(&id(n)).expect("rescanned row"))
                .is_empty(),
            "row {n} kept its review selection instead of taking a default tick"
        );
    }
}

#[test]
fn plan_refused_renders_the_items_unticked() {
    let mut broker = Broker::with_rows(vec![safe(1, true), safe(2, true)]);
    broker.create_plan = Box::new(|| {
        Err(rpc(
            ErrorData::PlanRefused {
                refusals: vec![Refusal {
                    candidate_id: Some(id(2)),
                    reason: "it cannot be backed up".into(),
                }],
            },
            "bind refused the plan",
        ))
    });
    let mut model = scanned_default(&mut broker);

    moved(&mut broker, &mut model);

    assert_eq!(model.phase(), LeftoversPhase::Review);
    assert!(model.plan().is_none());
    let refused = model.item(&id(2)).expect("refused");
    assert!(refused.refused);
    assert!(!refused.checked);
    assert!(refused.refusal_reason.contains("cannot be backed up"));
    assert!(checked(&model, 1));
    assert_eq!(model.refusal_lines().len(), 1);
    assert!(
        model
            .error()
            .expect("an error")
            .contains("cannot be quarantined")
    );
    assert!(
        model.can_move(),
        "the item that was not refused keeps its tick"
    );
    assert_eq!(broker.execute_calls, 0);
    assert!(
        model
            .bars(None, None)
            .iter()
            .any(|b| b.title == text::BAR_SOME_REFUSED)
    );
}

#[test]
fn waiting_state_shows_the_code_when_the_broker_dialog_is_up() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);

    let calls = model.move_items(RestorePoint::HighRisk);
    assert!(matches!(calls[..], [LeftoversCall::CreatePlan(_)]));
    assert_eq!(model.waiting_title(), "Preparing the plan…");
    let calls = model.on_plan_created(Ok(plan("A1B2-C3D4", Vec::new())));
    assert_eq!(calls[0], LeftoversCall::AllowForeground);
    assert!(matches!(calls[1], LeftoversCall::Execute(_)));
    shown(&mut model, 1);

    assert_eq!(model.phase(), LeftoversPhase::Waiting);
    assert!(model.prompt_up());
    assert_eq!(model.waiting_code_text(), "A1B2-C3D4");
    assert!(model.waiting_detail().contains("Nothing has been moved"));
    // The move's own wait names its selection.
    assert_eq!(model.waiting_facts()[0].0, text::FACT_SELECTION);
    assert!(
        model
            .waiting_title()
            .contains("Confirm in the Purge security prompt")
    );
    // The shell must not hand this page another broker link now (LeftoversNavigator.TryShow).
    assert!(model.is_changing());

    model.on_executed(Ok(complete(1, 0)));
    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert!(!model.is_changing());
}

#[test]
fn the_holder_decision_precedes_execution_and_preserves_the_restart_undo() {
    use purge_model::exec::session::{LockerAction, LockerDisposition};
    use purge_rpc::methods::LockerOffer;

    for close in [true, false] {
        let mut broker = Broker::with_rows(vec![safe(1, true)]);
        let mut model = scanned_default(&mut broker);
        let mut planned = plan("A1B2-C3D4", Vec::new());
        let locker = Locker {
            pid: 42,
            name: "Vendor Update Service".into(),
            service: Some("VendorSvc".into()),
        };
        planned.lockers.push(LockerOffer {
            locker: locker.clone(),
            refusal: None,
        });
        model.move_items(RestorePoint::HighRisk);
        assert!(model.on_plan_created(Ok(planned)).is_empty());
        assert!(!model.prompt_up());
        let [offer] = model.locker_offers().unwrap() else {
            panic!("expected one service")
        };
        assert_eq!(
            text::locker_offer(offer),
            "Vendor Update Service (service VendorSvc)"
        );
        assert_eq!(text::CLOSE_LOCKERS, "Close them and move");
        assert_eq!(text::REBOOT_LOCKERS, "Move at the next restart instead");
        let calls = model.choose_lockers(close);
        let [
            LeftoversCall::AllowForeground,
            LeftoversCall::Execute(params),
        ] = calls.as_slice()
        else {
            panic!("expected the broker prompt")
        };
        assert_eq!(params.close_lockers, close);
        assert_eq!(params.restore_point, RestorePoint::HighRisk);
        assert!(model.choose_lockers(!close).is_empty());
        let mut result = complete(u32::from(close), 0);
        if !close {
            result.counts.pending_reboot = 1;
            result.outcome = Outcome::Partial;
        } else {
            result.locker_actions.push(LockerAction {
                locker,
                start_time: 1,
                ts_session: Some(0),
                restart_manager: None,
                service_stop: Some(purge_model::exec::session::ServiceStopObservation {
                    pid: Some(101),
                    start_time: Some(2),
                }),
                disposition: LockerDisposition::Graceful,
            });
        }
        model.on_executed(Ok(result));
        assert!(model.can_undo(), "a queued move can also be undone");
        assert_eq!(
            model
                .locker_outcomes()
                .first()
                .is_some_and(|line| line.starts_with("Closed 1")),
            close
        );
        assert!(
            model
                .locker_outcomes()
                .iter()
                .all(|line| !line.contains("PID"))
        );
    }
}

#[test]
fn interrupted_closure_describes_the_uncertain_outcome_in_results_and_history() {
    use purge_model::exec::session::{Locker, LockerAction, LockerDisposition};

    for disposition in [
        LockerDisposition::Attempting { force: false },
        LockerDisposition::Interrupted { force: true },
    ] {
        let text = text::locker_outcomes(&[LockerAction {
            locker: Locker {
                pid: 81,
                name: "Vendor app".into(),
                service: None,
            },
            start_time: 42,
            ts_session: Some(1),
            service_stop: None,
            restart_manager: None,
            disposition,
        }]);
        assert_eq!(
            text,
            [
                "Closure of Vendor app (PID 81) was interrupted before Purge could confirm it closed."
            ]
        );
    }
}

#[test]
fn quarantine_is_the_default_and_the_move_asks_for_no_delete() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);

    assert!(!model.delete_after());
    assert_eq!(model.move_text(), "Move 1 item to quarantine…");
    assert_eq!(
        text::DELETE_AFTER_TEXT,
        "Delete files after moving to quarantine"
    );
    moved(&mut broker, &mut model);

    assert_eq!(broker.execute_calls, 1);
    assert_eq!(broker.delete_calls, 0);
    assert!(model.delete_after_result().is_none());
    assert_eq!(model.result_title(), Some("Cleanup finished"));
}

#[test]
fn the_tick_asks_the_broker_for_the_delete_step_and_the_result_says_what_it_did() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| Ok(deleted(DeleteAfterOutcome::Deleted, 1, 0)));
    let mut model = scanned_default(&mut broker);

    let version = model.list_version();
    model.set_delete_after(true);
    assert_eq!(model.move_text(), "Move 1, then delete files…");
    // The tick changes the button's words and nothing else (no list rebuild).
    assert_eq!(model.list_version(), version);
    assert_eq!(model.footer().hint, text::TWO_PROMPTS_HINT);

    let calls = model.move_items(RestorePoint::Off);
    broker.run(&mut model, calls);

    // One request, the one with the delete step; the plain execute is not also sent.
    assert_eq!(broker.delete_calls, 1);
    assert_eq!(broker.execute_calls, 0);
    assert_eq!(broker.last_restore_point, Some(RestorePoint::Off));
    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert_eq!(model.result_title(), Some("Cleanup finished"));
    let said = model.delete_after_result().expect("the delete line");
    assert!(said.starts_with(
        "Then deleted for good, as you asked: 1 quarantined item. That cannot be undone."
    ));
    assert!(!said.contains("Registry and other changes of this cleanup can still be undone"));
    // Off again for the next move.
    assert!(!model.delete_after());
    assert!(broker.foreground[0] >= 1);
}

#[test]
fn a_declined_or_failed_delete_step_leaves_the_items_in_quarantine_and_says_so() {
    for (outcome, purged, kept, starts) in [
        (
            DeleteAfterOutcome::Declined,
            0,
            2,
            "Nothing was deleted: the delete prompt was cancelled. What was moved is in quarantine and can be put back while Purge still holds the files",
        ),
        (
            DeleteAfterOutcome::Failed,
            0,
            2,
            "The delete did not complete, and no item was fully deleted. Some files may already be gone; see History for each item's outcome.",
        ),
        (
            DeleteAfterOutcome::Nothing,
            0,
            0,
            "Nothing was deleted: this cleanup left nothing in quarantine that can be deleted now.",
        ),
        (
            DeleteAfterOutcome::Partial,
            1,
            1,
            "Finished deleting 1 item for good. See History for each item's outcome; 1 item was not fully deleted.",
        ),
    ] {
        let mut broker = Broker::with_rows(vec![safe(1, true)]);
        broker.execute = Box::new(move || Ok(deleted(outcome, purged, kept)));
        let mut model = scanned_default(&mut broker);
        model.set_delete_after(true);

        moved(&mut broker, &mut model);

        // The move's own result is unchanged; the delete line never claims a delete that did not happen.
        assert_eq!(model.phase(), LeftoversPhase::Result);
        let expected_title = if matches!(
            outcome,
            DeleteAfterOutcome::Partial | DeleteAfterOutcome::Failed
        ) {
            "Cleanup partly finished"
        } else {
            "Cleanup finished"
        };
        assert_eq!(model.result_title(), Some(expected_title));
        let said = model.delete_after_result().expect("the delete line");
        assert!(said.starts_with(starts), "{said}");
        if matches!(
            outcome,
            DeleteAfterOutcome::Partial | DeleteAfterOutcome::Failed
        ) {
            assert!(!model.result_detail().unwrap().contains("Put back restores"));
            assert_eq!(model.undo_text(), "Review remaining changes in History…");
            assert!(model.undo_opens_history());
        }
        assert!(model.can_undo());
    }

    // An answer without the step at all (a broker that does not know the request) claims nothing.
    let none = text::describe_delete_after(None, false);
    assert!(none.starts_with("The delete step did not run. What was moved is in quarantine"));
    assert!(!none.contains("deleted for good"));
}

/// Review M1: after a delete step that deleted something, the result page never offers "Put back
/// all". Nothing left to undo: no button. Registry changes left: "Review remaining changes in History…". Items
/// still in quarantine: "Review remaining changes in History…". Each opens History & undo.
#[test]
fn after_a_delete_step_the_undo_button_never_promises_what_was_deleted() {
    fn after(done: u32, step: Option<DeleteAfter>) -> (LeftoversModel, Broker) {
        let mut broker = Broker::with_rows(vec![safe(1, true)]);
        broker.execute = Box::new(move || {
            let mut result = complete(done, 0);
            result.delete_after = step;
            Ok(result)
        });
        let mut model = scanned_default(&mut broker);
        model.set_delete_after(true);
        moved(&mut broker, &mut model);
        (model, broker)
    }
    let step = |outcome, purged, kept| {
        Some(DeleteAfter {
            outcome,
            purged,
            kept,
        })
    };

    // Two files moved, both deleted, nothing else changed: nothing to undo, no button.
    let (all, _) = after(2, step(DeleteAfterOutcome::Deleted, 2, 0));
    assert!(!all.can_undo());

    // Two files deleted and a registry change besides: the registry change can still be undone.
    let (mut registry, mut registry_broker) = after(3, step(DeleteAfterOutcome::Deleted, 2, 0));
    assert!(registry.can_undo());
    assert_eq!(registry.undo_text(), "Review remaining changes in History…");
    assert!(registry.undo_opens_history());
    assert_eq!(registry.click_undo_all(), [LeftoversCall::OpenHistory]);
    let calls = registry.undo_all();
    registry_broker.run(&mut registry, calls);
    assert_eq!(registry_broker.undo_calls, [0, 0]);
    assert_eq!(registry.phase(), LeftoversPhase::Result);
    assert!(registry.error().is_none());
    assert_eq!(
        registry.info(),
        Some("Open History & undo to put back what this cleanup still holds.")
    );

    // One deleted, one declined: what is still in quarantine can be put back, from History.
    let (mut partial, mut partial_broker) = after(2, step(DeleteAfterOutcome::Partial, 1, 1));
    assert!(partial.can_undo());
    assert_eq!(partial.undo_text(), "Review remaining changes in History…");
    assert!(partial.undo_opens_history());
    let calls = partial.undo_all();
    partial_broker.run(&mut partial, calls);
    assert_eq!(partial_broker.undo_calls, [0, 0]);

    // Nothing deleted (declined): everything is in quarantine, the button is the usual one.
    let (mut declined_page, mut declined_broker) =
        after(2, step(DeleteAfterOutcome::Declined, 0, 2));
    assert!(declined_page.can_undo());
    assert_eq!(declined_page.undo_text(), "Put back all");
    assert!(!declined_page.undo_opens_history());

    // A link that has ended never gets an undo sent into it, and no "ended while putting things back".
    declined_page.set_broker_live(false);
    assert!(declined_page.undo_opens_history());
    let calls = declined_page.undo_all();
    declined_broker.run(&mut declined_page, calls);
    assert_eq!(declined_broker.undo_calls, [0, 0]);
    assert_eq!(declined_page.phase(), LeftoversPhase::Result);
    assert!(declined_page.error().is_none());
}

fn with_launcher() -> LeftoversOptions {
    LeftoversOptions {
        can_relaunch: true,
        ..LeftoversOptions::default()
    }
}

/// A page that moved one item over `broker` and can start a new broker.
fn moved_with_launcher(broker: &mut Broker) -> LeftoversModel {
    broker.rows = vec![safe(1, true)];
    let mut model = scanned(broker, with_launcher(), false);
    moved(broker, &mut model);
    assert_eq!(model.phase(), LeftoversPhase::Result);
    model
}

/// DECISIONS 2026-11-24 (A): a completed move ends the broker, so "Put back all" over the dead link
/// starts a new broker in place, then sends `undo.run` over the new one, and the "Put back" result
/// shows on the same page. Nothing goes into the dead link, and History is not opened.
#[test]
fn put_back_all_over_an_ended_link_starts_a_new_broker_and_undoes_on_the_page() {
    let mut broker = Broker::new();
    let mut model = moved_with_launcher(&mut broker);
    model.set_broker_live(false);
    assert!(!model.undo_opens_history());
    assert!(model.can_undo());

    let calls = model.click_undo_all();
    assert_eq!(calls, [LeftoversCall::Relaunch]);
    assert_eq!(model.waiting_title(), text::UNDO_STARTING_TITLE);
    broker.generation = 1;
    let calls = model.on_relaunch(BrokerLaunch::started());
    assert_eq!(model.waiting_title(), text::UNDO_WAITING_TITLE);
    broker.run(&mut model, calls);

    assert_eq!(broker.undo_calls, [0, 1]);
    assert_eq!(broker.foreground[1], 1);
    assert_eq!(model.phase(), LeftoversPhase::Undone);
    assert_eq!(model.undo_title(), Some("Put back"));
    assert!(model.error().is_none());
    assert!(model.broker_is_live());
    // The new broker's prompt reports to the page.
    shown(&mut model, 3);
    assert_eq!(model.code(), Some(code("ABCD-EF01")));
}

/// The broker refuses because it is closing after the move, or the request could not be written:
/// nothing was done, so the page starts a new broker and puts back over it.
#[test]
fn put_back_all_while_the_broker_is_closing_starts_a_new_broker() {
    for refusal in [
        rpc(
            ErrorData::Runtime {
                message: "the broker is closing".into(),
                refused: None,
                level: None,
            },
            "the broker is closing",
        ),
        CallError::link("The administrator part is not running.", true),
    ] {
        let mut broker = Broker::new();
        broker.undo[0] = Box::new(move || Err(refusal.clone()));
        let mut model = moved_with_launcher(&mut broker);
        let calls = model.undo_all();
        broker.run(&mut model, calls);
        assert_eq!(broker.undo_calls, [1, 1]);
        assert_eq!(broker.launches, 1);
        assert_eq!(model.phase(), LeftoversPhase::Undone);
        assert!(model.error().is_none());
    }

    // Without a launcher, the same refusal says that nothing was put back: no "Interrupted".
    let mut lone = Broker::with_rows(vec![safe(1, true)]);
    lone.undo[0] = Box::new(|| Err(CallError::link("gone", true)));
    let mut page = scanned_default(&mut lone);
    moved(&mut lone, &mut page);
    let calls = page.undo_all();
    lone.run(&mut page, calls);
    assert_eq!(page.phase(), LeftoversPhase::Result);
    let error = page.error().expect("an error");
    assert!(error.starts_with("Nothing was put back"));
    assert!(!error.contains("cannot tell"));
}

/// The admin explanation declined ("Not now") or UAC cancelled: nothing is sent, the page stays on
/// its result and says "Not put back: administrator permission was not given."
#[test]
fn put_back_all_without_admin_permission_says_nothing_was_put_back() {
    for launch in [
        BrokerLaunch::declined(),
        BrokerLaunch::cancelled("The Windows prompt was cancelled."),
    ] {
        let mut broker = Broker::new();
        broker.relaunch = Box::new(move || launch.clone());
        let mut model = moved_with_launcher(&mut broker);
        model.set_broker_live(false);
        let calls = model.undo_all();
        broker.run(&mut model, calls);
        assert_eq!(broker.undo_calls, [0, 0]);
        assert_eq!(model.phase(), LeftoversPhase::Result);
        assert_eq!(
            model.info(),
            Some("Not put back: administrator permission was not given.")
        );
        assert!(model.error().is_none());
        assert!(model.can_undo(), "the button is offered again");
    }

    // A launch that failed names its reason, still on the result page.
    let mut failed = Broker::new();
    failed.relaunch = Box::new(|| BrokerLaunch::failed("broker missing"));
    let mut page = moved_with_launcher(&mut failed);
    page.set_broker_live(false);
    let calls = page.undo_all();
    failed.run(&mut page, calls);
    assert_eq!(page.phase(), LeftoversPhase::Result);
    assert_eq!(
        page.error(),
        Some("Not put back: the administrator part could not be started. broker missing")
    );
}

/// After a delete step that deleted something, "Put back…" still routes to History, launcher or not.
#[test]
fn after_a_delete_step_the_undo_button_still_routes_to_history_with_a_launcher() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| {
        let mut result = complete(3, 0);
        result.delete_after = Some(DeleteAfter {
            outcome: DeleteAfterOutcome::Deleted,
            purged: 2,
            kept: 0,
        });
        Ok(result)
    });
    let mut model = scanned(&mut broker, with_launcher(), false);
    model.set_delete_after(true);
    moved(&mut broker, &mut model);
    for live in [true, false] {
        model.set_broker_live(live);
        assert!(model.undo_opens_history());
        let calls = model.undo_all();
        broker.run(&mut model, calls);
        assert_eq!(broker.undo_calls, [0, 0]);
        assert_eq!(broker.launches, 0);
        assert_eq!(
            model.info(),
            Some("Open History & undo to put back what this cleanup still holds.")
        );
    }
}

#[test]
fn the_waiting_state_says_when_the_second_prompt_is_the_one_to_confirm() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);
    model.set_delete_after(true);

    let _ = model.move_items(RestorePoint::HighRisk);
    let calls = model.on_plan_created(Ok(plan("A1B2-C3D4", Vec::new())));
    let Some(LeftoversCall::Execute(params)) = calls.get(1) else {
        panic!("plan.execute: {calls:?}");
    };
    assert!(params.delete_after);
    shown(&mut model, 1);
    assert_eq!(model.code(), Some(code("A1B2-C3D4")));
    assert!(
        model
            .waiting_title()
            .contains("Confirm in the Purge security prompt")
    );
    assert!(
        model
            .waiting_detail()
            .contains("It approves the move only; a second prompt then asks about deleting")
    );

    let calls = model.on_progress(&Progress {
        request: RequestId(1),
        program_id: None,
        phase: DELETE_AFTER_PHASE.into(),
        done: 1,
        total: Some(1),
        grace_wait_secs: None,
    });
    assert_eq!(calls, [LeftoversCall::AllowForeground]);
    assert!(
        model
            .waiting_title()
            .contains("second Purge security prompt")
    );
    assert_eq!(
        model.waiting_detail(),
        "The items are in quarantine. Nothing has been deleted yet."
    );
    // The first prompt's code is not shown for the second prompt; the broker announces its own.
    assert!(model.code().is_none());
    assert!(!model.prompt_up());
    shown(&mut model, 2);
    assert_eq!(model.code(), Some(code("E5F6-A7B8")));
    assert!(model.prompt_up());
    assert!(model.is_changing());

    model.on_executed(Ok(deleted(DeleteAfterOutcome::Declined, 0, 1)));
    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert!(
        model
            .delete_after_result()
            .expect("the line")
            .starts_with("Nothing was deleted: the delete prompt was cancelled.")
    );
}

#[test]
fn a_cancelled_move_prompt_with_the_tick_moves_and_deletes_nothing() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| Err(declined()));
    let mut model = scanned_default(&mut broker);
    model.set_delete_after(true);

    moved(&mut broker, &mut model);

    assert_eq!(model.phase(), LeftoversPhase::Review);
    assert_eq!(
        model.info(),
        Some("Nothing was moved: the prompt was cancelled.")
    );
    assert!(model.result().is_none());
    assert!(model.delete_after_result().is_none());
    // The choice is the user's and stays as it was for the next try.
    assert!(model.delete_after());
}

#[test]
fn attention_rows_come_from_plan_create_including_absorbed_ids() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let absorbed: CandidateRef = "c-00000000abad1dea".parse().expect("an id");
    let mut model = scanned_default(&mut broker);
    let _ = model.move_items(RestorePoint::HighRisk);
    let _ = model.on_plan_created(Ok(plan(
        "A1B2-C3D4",
        vec![AttentionItem {
            candidate_id: absorbed,
            display_name: r"C:\Users\tester\AppData\Local\Mozilla\cache".into(),
            kind: ItemKind::Folder,
            band: Band::Likely,
            size_bytes: None,
            reasons: vec![AttentionReason::Inside, AttentionReason::UserData],
        }],
    )));

    assert_eq!(model.attention().len(), 1);
    let attention = &model.attention()[0];
    assert_eq!(attention.candidate_id, absorbed);
    assert!(attention.reasons_text().contains("inside another item"));
    assert!(attention.reasons_text().contains("holds your data"));
    assert!(model.item(&absorbed).is_none());
    assert_eq!(
        model.attention_header().as_deref(),
        Some("Items that need attention (1)")
    );
}

#[test]
fn complete_result_names_moved_and_already_gone() {
    let mut broker = Broker::with_rows(vec![safe(1, true), safe(2, true), safe(3, true)]);
    broker.execute = Box::new(|| {
        let mut result = complete(2, 1);
        result.restore_point = RestorePointOutcome::Created { sequence: 42 };
        Ok(result)
    });
    let mut model = scanned_default(&mut broker);

    moved(&mut broker, &mut model);

    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert!(
        model
            .result_title()
            .expect("a title")
            .contains("Cleanup finished")
    );
    let detail = model.result_detail().expect("a detail");
    assert!(detail.contains("2 completed"));
    assert!(detail.contains("1 already gone"));
    assert!(
        detail.ends_with(
            ". Put back restores what this cleanup still holds; it does not reinstall the program. History shows original locations and what you can still put back."
        ),
        "the receipt explains recovery: {detail}"
    );
    assert!(
        model
            .restore_point_text()
            .expect("a restore point")
            .contains("42")
    );
    assert!(model.can_undo());
    assert!(!model.can_retry_held());
    assert!(model.result_complete());
}

#[test]
fn partial_result_shows_held_lockers_and_failures() {
    let mut broker = Broker::with_rows(vec![safe(1, true), safe(2, true), safe(3, true)]);
    broker.execute = Box::new(|| {
        Ok(ExecResult {
            outcome: Outcome::Partial,
            session: session(),
            counts: OutcomeCounts {
                done: 1,
                held_retry: 1,
                failed: 1,
                ..OutcomeCounts::default()
            },
            held: vec![HeldItem {
                op: OpId(2),
                display_name: r"C:\Program Files\Mozilla\firefox.exe".into(),
                lockers: vec![Locker {
                    pid: 4242,
                    name: "firefox.exe".into(),
                    service: None,
                }],
            }],
            restore_point: RestorePointOutcome::NotRequested,
            locker_actions: Vec::new(),
            timings: None,
            delete_after: None,
        })
    });
    let mut model = scanned_default(&mut broker);

    moved(&mut broker, &mut model);

    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert!(
        model
            .result_title()
            .expect("a title")
            .contains("Cleanup partly finished")
    );
    assert_eq!(model.held_lines().len(), 1);
    assert!(model.held_lines()[0].contains("firefox.exe"));
    assert!(model.held_lines()[0].contains("4242"));
    assert_eq!(model.failed_lines().len(), 1);
    assert!(model.failed_lines()[0].contains("1 could not be moved"));
    assert!(model.can_retry_held());
    assert!(model.restore_point_text().is_none());
    assert!(!model.result_complete());

    // The retry goes out for the result's session through the broker's prompt.
    let calls = model.retry_held();
    assert_eq!(model.waiting_title(), text::CONFIRM_RETRY);
    // The retry's wait shows none of the last move's facts (its selection, its holder choice).
    assert!(model.waiting_facts().is_empty());
    broker.run(&mut model, calls);
    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert_eq!(model.info(), Some(text::RETRY_MOVED));
}

#[test]
fn a_result_that_was_not_closed_says_history_offers_recovery() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| {
        let mut result = complete(1, 0);
        result.outcome = Outcome::NotClosed;
        Ok(result)
    });
    let mut model = scanned_default(&mut broker);

    moved(&mut broker, &mut model);

    assert_eq!(
        model.result_title(),
        Some("The session was not recorded completely")
    );
    assert!(
        model
            .result_detail()
            .expect("a detail")
            .contains("History & undo offers recovery")
    );
}

#[test]
fn broker_death_mid_execute_never_claims_a_result() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| Err(CallError::link("The administrator part ended.", false)));
    let mut model = scanned_default(&mut broker);

    moved(&mut broker, &mut model);

    assert_eq!(model.phase(), LeftoversPhase::Interrupted);
    assert!(model.result().is_none());
    assert!(model.result_title().is_none());
    let error = model.error().expect("an error").to_owned();
    assert!(error.contains("cannot tell"));
    assert!(error.contains("History & undo"));
    assert!(!model.can_undo());
    let (title, text) = model.empty_panel().expect("the interrupted panel");
    assert_eq!(title, "A change was interrupted");
    assert_eq!(text, error);
}

#[test]
fn a_move_never_sent_says_nothing_was_moved() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| {
        Err(CallError::link(
            "The administrator part is not running.",
            true,
        ))
    });
    let mut model = scanned_default(&mut broker);

    moved(&mut broker, &mut model);

    assert_eq!(model.phase(), LeftoversPhase::Review);
    assert!(model.result().is_none());
    let error = model.error().expect("an error").to_owned();
    assert!(error.contains("Nothing was moved"), "{error}");
    assert!(!error.contains("cannot tell"));
    assert!(checked(&model, 1), "the review is kept as it was");
}

#[test]
fn consent_declined_does_nothing() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| Err(declined()));
    let mut model = scanned_default(&mut broker);

    moved(&mut broker, &mut model);

    assert_eq!(model.phase(), LeftoversPhase::Review);
    assert!(model.result().is_none());
    assert!(model.info().expect("a note").contains("Nothing was moved"));
    assert!(checked(&model, 1));
}

/// The S3 half of `S2CompletesHandsTheScanToS3AndThePlanRunsToTheResult` (the S2 half is the
/// pipeline's, package UI-MODEL-A): the request S2 builds, candidate paging for the scan it was
/// handed (no second scan), then plan.create and plan.execute with the confirm dialog's choice.
#[test]
fn the_hand_off_shows_the_scan_it_was_given_and_the_plan_runs_to_the_result() {
    let scan_id: ScanId = "s-00000000005c5c52".parse().expect("a scan id");
    let request = LeftoversRequest {
        program_id: program("HKLM|64|prog-1"),
        program_name: "Mozilla Firefox".into(),
        session_id: Some(uninstall_session()),
        scan_id,
        mode: ScanMode::Post,
        restore_point: RestorePoint::Always,
        quiet: false,
        broker: Some("the S2 link"),
    };
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = LeftoversModel::new(LeftoversOptions::default());
    let shown = model.try_show(request).expect("taken");
    assert_eq!(shown.broker, Some("the S2 link"));
    broker.run(&mut model, shown.calls);

    assert_eq!(broker.scan_calls, 0);
    assert_eq!(model.scan().expect("a scan").scan_id, scan_id);
    assert_eq!(model.program_name(), "Mozilla Firefox");
    assert_eq!(model.title(), "Leftovers of Mozilla Firefox");
    assert_eq!(model.subtitle(), "Post-uninstall scan · 1 items");
    assert_eq!(model.app_initial().as_deref(), Some("M"));
    assert!(checked(&model, 1));
    assert_eq!(model.waiting_for_review(), 1);

    let calls = model.click_move();
    broker.run(&mut model, calls);

    assert_eq!(broker.create_plan_calls, 1);
    assert_eq!(broker.execute_calls, 1);
    assert_eq!(broker.last_restore_point, Some(RestorePoint::Always));
    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert!(
        model
            .result_title()
            .expect("a title")
            .contains("Cleanup finished")
    );
    assert!(model.can_undo());
}

/// `LeftoversNavigator.TryShow`: while a change is on its way the page takes no new request (its
/// link would end the running change), and a request without a link says so.
#[test]
fn a_request_is_refused_while_a_change_runs_and_one_without_a_link_says_it_ended() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);
    let _ = model.move_items(RestorePoint::HighRisk);
    assert!(model.is_changing());
    let request = LeftoversRequest {
        program_id: program("HKLM|64|x"),
        program_name: "Other".into(),
        session_id: None,
        scan_id: ScanId::from_bits(9),
        mode: ScanMode::External,
        restore_point: RestorePoint::HighRisk,
        quiet: true,
        broker: Some(7_u8),
    };
    let refused = model.try_show(request.clone()).expect_err("refused");
    assert_eq!(refused.broker, Some(7));
    assert!(model.is_changing());

    let mut fresh = LeftoversModel::new(LeftoversOptions::default());
    let shown = fresh
        .try_show(LeftoversRequest {
            broker: None,
            ..request
        })
        .expect("taken");
    assert!(shown.calls.is_empty());
    assert_eq!(fresh.phase(), LeftoversPhase::Empty);
    assert_eq!(
        fresh.empty_panel().map(|p| p.0),
        Some("The administrator part ended")
    );
    assert!(!fresh.broker_is_live());
}

#[test]
fn the_detail_pane_asks_explain_once_and_shows_the_evidence() {
    let mut broker = Broker::with_rows(vec![
        safe(1, true),
        row(2, Band::Weak, Category::Cache, ItemKind::Folder, false),
    ]);
    let mut model = scanned_default(&mut broker);

    let calls = model.select(id(1));
    assert!(matches!(calls[..], [LeftoversCall::Explain(_)]));
    // A second selection while explain is on its way sends nothing more.
    assert!(model.select(id(1)).is_empty());
    broker.run(&mut model, calls);
    let detail = model.detail().expect("the pane");
    assert_eq!(detail.preselect, "Ticked");
    assert_eq!(detail.evidence.len(), 2);
    assert!(
        detail
            .evidence
            .iter()
            .all(|l| l.glyph == EvidenceGlyph::Explicit)
    );
    assert_eq!(
        detail.if_removed,
        "Moved to quarantine, restorable from History & undo"
    );
    assert_eq!(detail.found_by, "File · the program's files");

    // A weak item with nothing says it matches by name only; a failed explain is its blocker.
    let calls = model.select(id(2));
    assert_eq!(calls.len(), 1);
    assert!(
        model.detail().expect("pane").evidence[0]
            .text
            .contains("Name matches only")
    );
    model.on_explain(&id(2), Err(CallError::link("pipe closed", false)));
    let detail = model.detail().expect("pane");
    assert_eq!(detail.evidence[0].glyph, EvidenceGlyph::Warning);
    assert_eq!(detail.evidence[0].text, "pipe closed");
}

#[test]
fn weak_matches_are_hidden_counted_and_unticked_when_hidden_again() {
    let mut broker = Broker::with_rows(vec![
        safe(1, true),
        row(2, Band::Weak, Category::AppFiles, ItemKind::File, false),
    ]);
    let mut model = scanned_default(&mut broker);
    let rows = model.rows();
    // The header, then the one visible row: the weak match is hidden and counted.
    assert_eq!(rows.len(), 2);
    assert_eq!(model.row_name(rows[0]), "Files & folders, 1 (1 hidden)");
    assert_eq!(
        model.row_name(rows[1]),
        r"C:\Users\tester\AppData\Local\Leftover\1, Safe, ticked"
    );
    assert_eq!(model.weak_button_text(), "Show weak matches (1)");

    model.toggle_weak();
    assert_eq!(model.rows().len(), 3);
    assert_eq!(model.weak_button_text(), "Hide weak matches");
    model.set_checked(&id(2), true);
    model.toggle_weak();
    assert!(!checked(&model, 2), "hiding weak matches unticks them");

    let footer = model.footer();
    assert_eq!(footer.count, "1 of 2 selected · 1.0 KB");
    assert_eq!(footer.verdict, "1 item · 1.0 KB");
    assert_eq!(footer.detail, "1 file item");
    let bands = model.band_summary();
    assert_eq!(bands.safe_text, "Safe 1 · 1.0 KB");
    assert_eq!(bands.likely_text, "Likely 1 · 1.0 KB");
    assert_eq!(bands.protected_text, "Protected 0");

    model.toggle_expanded(0);
    assert_eq!(model.rows().len(), 1);
    assert_eq!(model.expand_all_text(), "Expand all");
    model.expand_all();
    assert_eq!(model.expand_all_text(), "Collapse all");
}

#[test]
fn a_baseline_build_offers_a_rescan_of_the_scan_shown() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);
    let scan_id = model.scan().expect("a scan").scan_id;
    let mut changed: BaselineChanged = serde_json::from_str(include_str!(
        "../../../purge-rpc/fixtures/notification.baseline.changed.json"
    ))
    .expect("the fixture");
    model.on_baseline_changed(&changed);
    assert!(!model.rescan_offered(), "another scan is offered");
    changed.rescan_offered = vec![scan_id];
    model.on_baseline_changed(&changed);
    assert!(model.rescan_offered());
    assert!(
        model
            .bars(None, None)
            .iter()
            .any(|b| b.action == Some(LeftoversAction::ScanAgain))
    );
}

#[test]
fn a_held_scan_bar_waits_for_the_change_and_otherwise_offers_the_scan() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);
    let bars = model.bars(Some("Git"), Some("7-Zip"));
    assert_eq!(bars[0].title, "A scan of Git is waiting for this page.");
    assert_eq!(bars[0].action, Some(LeftoversAction::ShowHeldScan));
    assert!(
        !bars
            .iter()
            .any(|b| b.action == Some(LeftoversAction::GoToUninstall))
    );
    let _ = model.move_items(RestorePoint::HighRisk);
    let bars = model.bars(Some("Git"), None);
    assert_eq!(bars[0].action, None);
    assert_eq!(bars[0].message, text::BAR_HELD_CHANGING);
    let idle = LeftoversModel::new(LeftoversOptions::default());
    assert_eq!(
        idle.bars(None, Some("7-Zip"))[0].title,
        "Next to uninstall: 7-Zip."
    );
}

#[test]
fn errors_say_what_the_broker_refused() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.create_plan = Box::new(|| {
        Err(rpc(
            ErrorData::CapExceeded {
                volume: r"C:\".into(),
                used: 10,
                needed: 20,
                cap: 25,
            },
            "cap",
        ))
    });
    let mut model = scanned_default(&mut broker);
    moved(&mut broker, &mut model);
    assert_eq!(
        model.error(),
        Some(
            r"The quarantine would pass its cap on C:\: 20 bytes are needed, 10 of 25 are in use."
        )
    );

    // A scan whose link ended says so on the empty page.
    let mut model = LeftoversModel::new(LeftoversOptions::default());
    let _ = model.scan_target(ScanTarget::Session(uninstall_session()), false);
    let _ = model.on_scan(Err(CallError::link("pipe closed", false)));
    assert_eq!(model.phase(), LeftoversPhase::Empty);
    assert_eq!(
        model.error(),
        Some("The administrator part ended before the scan finished. pipe closed")
    );
    let _ = model.scan_target(ScanTarget::Session(uninstall_session()), false);
    let _ = model.on_scan(Err(CallError::Cancelled));
    assert_eq!(model.info(), Some("The scan was cancelled."));
}

// ---- LeftoversBrokerTests (model parts): the params of each call ----------------------------

fn json(call: &LeftoversCall) -> String {
    match call {
        LeftoversCall::Scan(p) => serde_json::to_string(p),
        LeftoversCall::Candidates(p) => serde_json::to_string(p),
        LeftoversCall::CreatePlan(p) => serde_json::to_string(p),
        LeftoversCall::Execute(p) => serde_json::to_string(p),
        LeftoversCall::Undo(p) => serde_json::to_string(p),
        LeftoversCall::RetryHeld(p) => serde_json::to_string(p),
        LeftoversCall::Explain(p) => serde_json::to_string(p),
        other => Ok(format!("{other:?}")),
    }
    .expect("json")
}

/// A page with one scanned, ticked candidate, ready to move.
fn ready(delete_after: bool) -> LeftoversModel {
    let mut model = LeftoversModel::new(LeftoversOptions::default());
    let _ = model.scan_target(ScanTarget::Session(uninstall_session()), false);
    let _ = model.on_scan(Ok(scan_result(false)));
    let _ = model.on_candidates(Ok(CandidatesPage {
        total: 1,
        offset: 0,
        items: vec![safe(1, true)],
    }));
    model.set_delete_after(delete_after);
    model
}

#[test]
fn the_calls_carry_the_design_params() {
    let mut model = LeftoversModel::new(LeftoversOptions::default());
    let scan = model.scan_target(ScanTarget::Session(uninstall_session()), true);
    let scan = json(&scan[0]);
    assert!(
        scan.contains(r#""session_id":"u-0000000000000001""#),
        "{scan}"
    );
    assert!(scan.contains(r#""forced":true"#), "{scan}");
    let stored = LeftoversModel::new(LeftoversOptions::default())
        .scan_target(ScanTarget::Stored(program("HKLM|64|Git_is1")), false);
    assert_eq!(json(&stored[0]), r#"{"program_id":"HKLM|64|Git_is1"}"#);

    let mut model = ready(false);
    let create = model.move_items(RestorePoint::HighRisk);
    let create = json(&create[0]);
    assert!(
        create.contains(r#""scan_id":"s-0000000000000001""#),
        "{create}"
    );
    assert!(
        create.contains(r#""selected":["c-0000000000000001"]"#),
        "{create}"
    );
    assert!(!create.contains("allow_irreversible"), "{create}");
    let execute = model.on_plan_created(Ok(plan("A1B2-C3D4", Vec::new())));
    assert_eq!(
        json(&execute[1]),
        r#"{"plan_id":"p-feed000000000001","restore_point":"high_risk","delete_after":false}"#
    );
    model.on_executed(Ok(complete(1, 0)));

    let undo = model.undo_all();
    assert_eq!(json(&undo[1]), format!(r#"{{"session":"{SESSION}"}}"#));
    let _ = model.on_undone(Ok(UndoResult {
        outcome: Outcome::UndoConflicts,
        conflicts: vec![ConflictRow {
            op: OpId(3),
            display_name: r"C:\Program Files\Git\etc".into(),
            conflict: UndoConflict::DestinationExists,
        }],
        alerts: Vec::new(),
    }));
    assert_eq!(model.undo_title(), Some("Put back, with conflicts"));
    assert_eq!(
        model.undo_conflict_lines(),
        [r"C:\Program Files\Git\etc: DestinationExists"]
    );

    // The delete-after flag is the one thing a move with the tick adds.
    let mut model = ready(true);
    let _ = model.move_items(RestorePoint::HighRisk);
    let execute = model.on_plan_created(Ok(plan("A1B2-C3D4", Vec::new())));
    assert_eq!(
        json(&execute[1]),
        r#"{"plan_id":"p-feed000000000001","restore_point":"high_risk","delete_after":true}"#
    );
}

#[test]
fn sizes_read_as_the_winui_app_shows_them() {
    assert_eq!(format_size(0), "0 B");
    assert_eq!(format_size(1023), "1023 B");
    assert_eq!(format_size(1024), "1.0 KB");
    assert_eq!(format_size(2_726_297), "2.6 MB");
    assert_eq!(format_size(345_000_000), "329 MB");
    assert_eq!(format_size(10_737_418_240), "10.0 GB");
}

/// A partial run that left one item held.
fn held_result() -> ExecResult {
    ExecResult {
        outcome: Outcome::Partial,
        session: session(),
        counts: OutcomeCounts {
            done: 1,
            held_retry: 1,
            ..OutcomeCounts::default()
        },
        held: vec![HeldItem {
            op: OpId(2),
            display_name: r"C:\Program Files\Mozilla\firefox.exe".into(),
            lockers: Vec::new(),
        }],
        restore_point: RestorePointOutcome::NotRequested,
        locker_actions: Vec::new(),
        timings: None,
        delete_after: None,
    }
}

fn held_page(broker: &mut Broker, options: LeftoversOptions) -> LeftoversModel {
    broker.rows = vec![safe(1, true), safe(2, true)];
    broker.execute = Box::new(|| Ok(held_result()));
    let mut model = scanned(broker, options, false);
    moved(broker, &mut model);
    assert!(model.can_retry_held());
    model
}

/// Review SF1: a retry that never reached a broker tried nothing, so it is never "cannot tell", and
/// the result stays on the page.
#[test]
fn a_retry_that_never_reached_a_broker_keeps_the_result() {
    for refusal in [
        CallError::link("The administrator part is not running.", true),
        rpc(
            ErrorData::Runtime {
                message: "the broker is closing".into(),
                refused: None,
                level: None,
            },
            "the broker is closing",
        ),
    ] {
        let mut broker = Broker::new();
        broker.retry[0] = Box::new(move || Err(refusal.clone()));
        let mut model = held_page(&mut broker, LeftoversOptions::default());
        let calls = model.retry_held();
        broker.run(&mut model, calls);
        assert_eq!(broker.retry_calls, [1, 0]);
        assert_eq!(model.phase(), LeftoversPhase::Result);
        assert!(model.result().is_some());
        assert_eq!(model.error(), Some(text::RETRY_NEVER_SENT));
        assert!(model.can_retry_held());
    }
}

/// Review SF1: with a launcher, the retry starts a new broker and tries again over it, as
/// "Put back all" does.
#[test]
fn a_retry_that_never_reached_a_broker_starts_a_new_one() {
    let mut broker = Broker::new();
    broker.retry[0] = Box::new(|| Err(CallError::link("not running", true)));
    let mut model = held_page(&mut broker, with_launcher());
    let calls = model.retry_held();
    broker.run(&mut model, calls);
    assert_eq!(broker.retry_calls, [1, 1]);
    assert_eq!(broker.launches, 1);
    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert!(model.error().is_none());
    assert_eq!(model.info(), Some(text::RETRY_MOVED));
    assert!(model.broker_is_live());
}

/// Over a link the run ended, the retry starts a new broker first and sends nothing into the dead
/// link; a declined UAC tries nothing and keeps the result.
#[test]
fn a_retry_over_an_ended_link_starts_a_new_broker_first() {
    let mut broker = Broker::new();
    let mut model = held_page(&mut broker, with_launcher());
    model.set_broker_live(false);
    let calls = model.retry_held();
    assert_eq!(calls, [LeftoversCall::Relaunch]);
    assert_eq!(model.waiting_title(), text::RETRY_STARTING_TITLE);
    broker.run(&mut model, calls);
    assert_eq!(broker.retry_calls, [0, 1]);
    assert_eq!(model.info(), Some(text::RETRY_MOVED));

    let mut broker = Broker::new();
    broker.relaunch = Box::new(|| BrokerLaunch::cancelled("cancelled"));
    let mut model = held_page(&mut broker, with_launcher());
    model.set_broker_live(false);
    let calls = model.retry_held();
    broker.run(&mut model, calls);
    assert_eq!(broker.retry_calls, [0, 0]);
    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert_eq!(model.info(), Some(text::RETRY_NOT_PERMITTED));
}

/// Review SF2: a link that ends during a review empties the page to a panel that names the program;
/// a result keeps showing (undo and retry start a new broker).
#[test]
fn a_link_that_ends_during_a_review_ends_the_review() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);
    assert_eq!(model.phase(), LeftoversPhase::Review);
    assert!(model.can_move());
    model.on_link_ended();
    assert_eq!(model.phase(), LeftoversPhase::Empty);
    assert!(!model.can_move());
    assert_eq!(model.waiting_for_review(), 0);
    assert!(model.move_items(RestorePoint::HighRisk).is_empty());
    let (title, text) = model.empty_panel().expect("the panel");
    assert_eq!(title, text::LINK_GONE_TITLE);
    assert!(text.contains(model.program_name()), "{text}");
    assert!(text.contains("Nothing was moved"), "{text}");

    let mut broker = Broker::new();
    let mut model = moved_with_launcher(&mut broker);
    model.on_link_ended();
    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert!(!model.broker_is_live());
}

/// Review N2: the link ends while the move waits (so `on_link_ended` leaves the page alone), then
/// the move comes back never sent: the page ends as `on_link_ended` does instead of going back to a
/// review over the dead link. A scan that fails over a dead link ends the same way.
#[test]
fn a_move_never_sent_over_a_dead_link_ends_the_review() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);
    let calls = model.click_move();
    assert!(matches!(calls.as_slice(), [LeftoversCall::CreatePlan(_)]));
    model.on_link_ended();
    assert_eq!(
        model.phase(),
        LeftoversPhase::Waiting,
        "a change is on its way"
    );
    assert!(!model.broker_is_live());
    model.on_plan_created(Err(CallError::link("The administrator part ended.", true)));
    assert_eq!(model.phase(), LeftoversPhase::Empty);
    assert!(!model.can_move());
    assert!(model.error().is_none());
    let (title, text) = model.empty_panel().expect("the panel");
    assert_eq!(title, text::LINK_GONE_TITLE);
    assert!(text.contains("Nothing was moved"), "{text}");

    // Over a live but closing broker the review stays, as before.
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| Err(CallError::link("not running", true)));
    let mut model = scanned_default(&mut broker);
    moved(&mut broker, &mut model);
    assert_eq!(model.phase(), LeftoversPhase::Review);
    assert_eq!(model.error(), Some(text::MOVE_NEVER_SENT));

    // A scan sent over a link that had already ended.
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);
    model.set_broker_live(false);
    let calls = model.rescan();
    assert!(matches!(calls.as_slice(), [LeftoversCall::Scan(_)]));
    model.on_scan(Err(CallError::link("The administrator part ended.", true)));
    assert_eq!(model.phase(), LeftoversPhase::Empty);
    assert!(model.error().is_none());
    assert_eq!(
        model.empty_panel().expect("the panel").0,
        text::LINK_GONE_TITLE
    );
}

/// Review N3: the ended panel keeps nothing of the scan, so a later `baseline.changed` cannot offer
/// "Scan again" over the dead link, and no refusal or re-scan bar stays.
#[test]
fn the_ended_panel_keeps_nothing_of_the_scan() {
    let mut broker = Broker::with_rows(vec![safe(1, true), safe(2, true)]);
    broker.create_plan = Box::new(|| {
        Err(rpc(
            ErrorData::PlanRefused {
                refusals: vec![Refusal {
                    candidate_id: Some(id(2)),
                    reason: "it cannot be backed up".into(),
                }],
            },
            "bind refused the plan",
        ))
    });
    let mut model = scanned_default(&mut broker);
    let calls = model.rescan();
    broker.run(&mut model, calls);
    moved(&mut broker, &mut model);
    let scan_id = model.scan().expect("a scan").scan_id;
    assert!(model.rescan_message().is_some());
    assert!(!model.refusal_lines().is_empty());

    model.on_link_ended();
    assert!(model.scan().is_none());
    assert!(model.rescan_message().is_none());
    assert!(model.refusal_lines().is_empty());
    let mut changed: BaselineChanged = serde_json::from_str(include_str!(
        "../../../purge-rpc/fixtures/notification.baseline.changed.json"
    ))
    .expect("the fixture");
    changed.rescan_offered = vec![scan_id];
    model.on_baseline_changed(&changed);
    assert!(!model.rescan_offered());
    assert!(model.rescan().is_empty());
    let bars = model.bars(None, None);
    assert!(
        bars.iter()
            .all(|b| b.action != Some(LeftoversAction::ScanAgain))
    );
    assert!(bars.iter().all(|b| b.title != text::BAR_SOME_REFUSED));
    assert!(bars.iter().all(|b| b.title != text::BAR_RESCANNED));
}

/// Review N4: Move, the retry and "Put back all" act only in the phase that offers them, whatever
/// the page still holds from before.
#[test]
fn move_retry_and_undo_act_only_where_they_are_offered() {
    // Move from the result: the items are still ticked and the scan is still known.
    let mut broker = Broker::new();
    let mut model = moved_with_launcher(&mut broker);
    assert!(!model.can_move());
    assert!(model.move_items(RestorePoint::HighRisk).is_empty());
    assert_eq!(model.phase(), LeftoversPhase::Result);

    // "Put back all" a second time from the "Put back" result.
    let calls = model.undo_all();
    broker.run(&mut model, calls);
    assert_eq!(model.phase(), LeftoversPhase::Undone);
    assert!(!model.can_undo());
    assert!(model.undo_all().is_empty());
    assert!(model.click_undo_all().is_empty());
    assert_eq!(model.phase(), LeftoversPhase::Undone);
    assert_eq!(broker.undo_calls, [1, 0]);

    // A result that moved nothing has nothing to put back.
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    broker.execute = Box::new(|| Ok(complete(0, 0)));
    let mut model = scanned_default(&mut broker);
    moved(&mut broker, &mut model);
    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert!(!model.can_undo());
    assert!(model.undo_all().is_empty());
    assert_eq!(model.phase(), LeftoversPhase::Result);

    // The retry from the "Put back" result, and from a result with nothing held.
    let mut broker = Broker::new();
    let mut model = held_page(&mut broker, LeftoversOptions::default());
    let calls = model.undo_all();
    broker.run(&mut model, calls);
    assert_eq!(model.phase(), LeftoversPhase::Undone);
    assert!(!model.can_retry_held());
    assert!(model.retry_held().is_empty());
    assert_eq!(model.phase(), LeftoversPhase::Undone);
    let mut model = moved_with_launcher(&mut Broker::new());
    assert!(!model.can_retry_held());
    assert!(model.retry_held().is_empty());
    assert_eq!(broker.retry_calls, [0, 0]);
}

/// Review N10: a retry that ran without its prompt found nothing held any more, so it never says
/// the items were moved.
#[test]
fn a_retry_that_finds_nothing_held_says_so() {
    let mut broker = Broker::new();
    broker.retry_prompts = false;
    let mut model = held_page(&mut broker, LeftoversOptions::default());
    let calls = model.retry_held();
    broker.run(&mut model, calls);
    assert_eq!(broker.retry_calls, [1, 0]);
    assert_eq!(model.phase(), LeftoversPhase::Result);
    assert_eq!(model.info(), Some(text::RETRY_NOTHING_HELD));

    let mut broker = Broker::new();
    let mut model = held_page(&mut broker, LeftoversOptions::default());
    let calls = model.retry_held();
    broker.run(&mut model, calls);
    assert_eq!(model.info(), Some(text::RETRY_MOVED));
}

// ---- M4-LEFTOVERS-UI (docs/M4_PLAN.md F4, F5, F6; package 16) -----------------------------------

fn marked(mut row: CandidateRow, code: &str, message: &str) -> CandidateRow {
    row.warnings.push(purge_rpc::methods::Warning {
        code: code.into(),
        message: message.into(),
    });
    row
}

fn named(mut row: CandidateRow, name: &str) -> CandidateRow {
    row.display_name = name.into();
    row
}

fn other_user(n: u64, user: &str) -> CandidateRow {
    let row = named(
        row(n, Band::Blocked, Category::AppData, ItemKind::Folder, false),
        &format!(r"C:\Users\{user}\AppData\Roaming\Vendor"),
    );
    let row = marked(
        row,
        purge_rpc::methods::row_mark::OTHER_PROFILE,
        &format!(
            "Kept: in {user}'s profile. Purge does not change other users' files; that user can remove it by running Purge"
        ),
    );
    marked(
        row,
        purge_rpc::methods::row_mark::REPORT_ONLY,
        "Shown only: Purge does not remove this kind of item.",
    )
}

fn keep(rules: &[(ItemKind, &str)]) -> crate::keep::KeepList {
    let mut list = crate::keep::KeepList::default();
    for (kind, name) in rules {
        let rule = crate::keep::KeepRule::new(*kind, name).expect("a rule");
        assert_eq!(list.add(rule), Ok(true));
    }
    list
}

fn selected_of(calls: &[LeftoversCall]) -> Vec<CandidateRef> {
    match calls.first() {
        Some(LeftoversCall::CreatePlan(PlanCreateParams::Selected(p))) => {
            p.selected.as_slice().to_vec()
        }
        other => panic!("not a plan.create with its selection: {other:?}"),
    }
}

fn group_of(model: &LeftoversModel, n: u64) -> &LeftoverGroup {
    model
        .groups()
        .iter()
        .find(|g| {
            g.items
                .iter()
                .any(|&i| model.items()[i].candidate_id == id(n))
        })
        .expect("the row's group")
}

/// A kept row is never in `selected`, even when the broker preselected it.
#[test]
fn a_kept_row_is_never_in_selected_even_when_the_broker_preselected_it() {
    let kept_name = r"C:\Users\tester\AppData\Roaming\Notepad++\backup";
    let mut broker = Broker::with_rows(vec![
        safe(1, true),
        named(safe(2, true), kept_name),
        named(safe(3, true), &format!(r"{kept_name}\inside.txt")),
        row(4, Band::Likely, Category::AppFiles, ItemKind::File, false),
    ]);
    let options = LeftoversOptions {
        keep: keep(&[(ItemKind::Folder, kept_name)]),
        ..LeftoversOptions::default()
    };
    let mut model = scanned(&mut broker, options, false);
    assert!(checked(&model, 1));
    assert!(!checked(&model, 2), "kept although preselected");
    assert!(!checked(&model, 3), "inside a kept folder");
    let kept = model.item(&id(2)).expect("kept");
    assert!(kept.kept && !kept.selectable());
    assert_eq!(kept.why(), text::WHY_KEPT);
    assert_eq!(model.kept_count(), 2);

    // Nothing ticks it: its box, a click, the group box.
    model.set_checked(&id(2), true);
    let _ = model.click_row(id(3));
    let files = model.group_named(text::GROUP_FILES).expect("files");
    model.toggle_group(files);
    if !checked(&model, 1) {
        model.toggle_group(files);
    }
    assert!(!checked(&model, 2) && !checked(&model, 3));
    let row = model.item_row(1).expect("row");
    assert!(row.kept && !row.check_visible);

    model.set_checked(&id(4), true);
    let calls = model.click_move();
    assert_eq!(selected_of(&calls), [id(1), id(4)]);
    let LeftoversCall::CreatePlan(PlanCreateParams::Selected(params)) = &calls[0] else {
        panic!("{calls:?}");
    };
    assert_eq!(
        params.keep_rules,
        [crate::keep::KeepRule::new(ItemKind::Folder, kept_name)
            .unwrap()
            .restriction()]
    );
}

#[test]
fn an_unknown_kind_keeps_descendants_and_blocks_the_parent_in_review() {
    let parent = r"C:\Vendor";
    let unknown = r"C:\Vendor\data";
    let mut broker = Broker::with_rows(vec![
        named(
            row(1, Band::Safe, Category::AppFiles, ItemKind::Folder, true),
            parent,
        ),
        named(
            row(2, Band::Safe, Category::AppFiles, ItemKind::Unknown, true),
            unknown,
        ),
        named(safe(3, true), r"C:\Vendor\data\child.bin"),
    ]);
    let mut model = scanned(&mut broker, LeftoversOptions::default(), false);
    model.select(id(2));
    let rule = model.keep_rule_for_selected().unwrap();
    assert!(rule.keeps(ItemKind::File, r"C:\Vendor\data\child.bin"));
    assert!(
        model
            .item(&id(2))
            .unwrap()
            .kind_text()
            .starts_with("File or folder")
    );
    model.set_keep_rules(keep(&[(rule.kind, &rule.name)]));
    let ancestor = model.item(&id(1)).unwrap();
    assert!(ancestor.is_protected() && !ancestor.selectable());
    assert_eq!(ancestor.why(), text::WHY_CONTAINS_KEPT);
    assert!(!checked(&model, 1) && !checked(&model, 2) && !checked(&model, 3));
}

/// A rule made during the review takes the row's tick at once and stays over a re-scan; a rule
/// removed leaves the row unticked until the user ticks it.
#[test]
fn a_rule_added_in_the_review_unticks_the_row_and_holds_over_a_rescan() {
    let mut broker = Broker::with_rows(vec![safe(1, true), safe(2, true)]);
    let mut model = scanned_default(&mut broker);
    assert!(checked(&model, 2));
    let _ = model.select(id(2));
    let rule = model.keep_rule_for_selected().expect("offered");
    assert_eq!(rule.kind, ItemKind::File);
    let mut list = model.keep_rules().clone();
    assert_eq!(list.add(rule), Ok(true));
    model.set_keep_rules(list.clone());
    assert!(!checked(&model, 2));
    assert!(model.keep_rule_for_selected().is_none(), "already kept");
    assert!(
        model
            .detail()
            .expect("pane")
            .notes
            .contains(&text::NOTE_KEPT.to_owned())
    );

    let calls = model.rescan();
    broker.run(&mut model, calls);
    assert!(checked(&model, 1));
    assert!(
        !checked(&model, 2),
        "the re-scan's ticks leave the kept row out"
    );

    let only = list.rules()[0].clone();
    assert_eq!(list.remove(0), Ok(Some(only)));
    model.set_keep_rules(list);
    assert!(!model.item(&id(2)).expect("row").kept);
    assert!(!checked(&model, 2), "no tick comes back on its own");
    let _ = model.click_row(id(2));
    assert!(checked(&model, 2));
}

#[test]
fn keep_rules_are_frozen_from_plan_creation_through_consent() {
    let saved = keep(&[(ItemKind::Folder, r"C:\Other\Profiles")]);
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned(
        &mut broker,
        LeftoversOptions {
            keep: saved.clone(),
            ..LeftoversOptions::default()
        },
        false,
    );
    model.select(id(1));
    assert!(model.keep_rule_for_selected().is_some());
    assert!(!model.click_move().is_empty());
    assert!(!model.can_edit_keep_rules());
    assert!(model.keep_rule_for_selected().is_none());
    model.set_keep_rules(KeepList::default());
    assert_eq!(model.keep_rules(), &saved);

    assert!(
        !model
            .on_plan_created(Ok(plan("A1B2-C3D4", Vec::new())))
            .is_empty()
    );
    shown(&mut model, 1);
    assert!(!model.can_edit_keep_rules());
    model.set_keep_rules(KeepList::default());
    assert_eq!(model.keep_rules(), &saved);
    model.on_executed(Ok(complete(1, 0)));
    assert!(model.can_edit_keep_rules());
    model.set_keep_rules(KeepList::default());
    assert!(model.keep_rules().rules().is_empty());
}

/// Package 16: a group box never ticks an Other-users, report-only, Tidy-up or kept row, even a
/// Safe one the broker preselected.
#[test]
fn a_group_box_never_ticks_other_users_report_only_tidy_up_or_kept_rows() {
    use purge_rpc::methods::row_mark;
    let mut other = other_user(2, "alex");
    other.band = Band::Safe;
    other.preselected = true;
    let rows = vec![
        safe(1, false),
        other,
        marked(safe(3, true), row_mark::REPORT_ONLY, "Shown only"),
        marked(safe(4, true), TIDY_UP_MARK, "Not ticked: new"),
        named(safe(5, true), r"C:\kept"),
    ];
    let mut broker = Broker::with_rows(rows);
    let options = LeftoversOptions {
        keep: keep(&[(ItemKind::File, r"C:\kept")]),
        ..LeftoversOptions::default()
    };
    let mut model = scanned(&mut broker, options, false);
    for n in 2..=5 {
        assert!(!checked(&model, n), "row {n} starts unticked");
    }
    assert_eq!(group_of(&model, 2).kind, GroupKind::OtherUsers);
    assert_eq!(group_of(&model, 3).kind, GroupKind::ReportOnly);
    assert_eq!(group_of(&model, 4).kind, GroupKind::TidyUp);
    assert_eq!(group_of(&model, 5).kind, GroupKind::List);
    for g in 0..model.groups().len() {
        model.toggle_group(g);
        model.toggle_group(g);
        model.toggle_group(g);
        let header = model.group_header(g, 0).expect("header");
        if header.kind == GroupKind::TidyUp {
            assert!(!header.tick_visible, "{} has no box", header.name);
        }
        if header.kind != GroupKind::List {
            assert!(!header.tick_enabled, "{} has a working box", header.name);
            assert!(!model.group_can_tick(g));
        }
    }
    assert!(
        checked(&model, 1),
        "the list group's box ticked its Safe row"
    );
    for n in 2..=5 {
        assert!(!checked(&model, n), "row {n} was ticked by a group box");
    }
    // Tidy-up rows are ticked one at a time; the others never.
    for n in [2, 3, 5] {
        let _ = model.click_row(id(n));
        assert!(!checked(&model, n), "row {n}");
    }
    let _ = model.click_row(id(4));
    assert!(checked(&model, 4), "a Tidy-up row takes its own tick");
}

/// I5, I6: what a new scanner, a pack or Tidy-up found is never ticked for you, whatever the
/// broker said, and the detail pane says why.
#[test]
fn new_scanner_and_pack_rows_are_never_ticked_for_you_and_say_why() {
    use purge_rpc::methods::row_mark;
    let mut broker = Broker::with_rows(vec![
        marked(safe(1, true), row_mark::NEW_SCANNER, "Not ticked: new"),
        marked(
            marked(safe(2, true), row_mark::NEW_SCANNER, "Not ticked: new"),
            row_mark::KB_PACK,
            "From a knowledge pack",
        ),
        safe(3, true),
    ]);
    let mut model = scanned_default(&mut broker);
    assert!(!checked(&model, 1));
    assert!(!checked(&model, 2));
    assert!(checked(&model, 3));
    let _ = model.select(id(2));
    let detail = model.detail().expect("pane");
    assert_eq!(detail.unticked_reasons, ["Not ticked: new"]);
    let notes = detail.notes;
    assert_eq!(
        notes,
        [
            text::NOTE_NEW_SCANNER.to_owned(),
            text::NOTE_KB_PACK.to_owned()
        ]
    );
    // The user may still tick them.
    let _ = model.click_row(id(1));
    assert!(checked(&model, 1));
    let _ = model.click_row(id(3));
    assert!(!checked(&model, 3));
    assert_eq!(
        model.detail().expect("pane").unticked_reasons,
        [text::INITIALLY_TICKED]
    );
}

/// M4 F5: other users' rows are one section, by user, with no box, and the pane names the user.
#[test]
fn other_users_rows_are_a_section_by_user_that_names_them() {
    let mut odd = other_user(4, "x");
    odd.warnings[0].message = "Kept: somewhere else".into();
    let mut broker = Broker::with_rows(vec![
        safe(1, true),
        other_user(2, "Zoe"),
        other_user(3, "alex"),
        odd,
    ]);
    let mut model = scanned_default(&mut broker);
    let g = model
        .group_named(text::GROUP_OTHER_USERS)
        .expect("the section");
    let section = &model.groups()[g];
    assert!(section.is_section);
    assert_eq!(
        model.groups().last().map(|g| g.kind),
        Some(GroupKind::OtherUsers)
    );
    let order: Vec<String> = section
        .items
        .iter()
        .map(|&i| model.items()[i].other_user())
        .collect();
    assert_eq!(order, ["alex", text::ANOTHER_USER, "Zoe"]);
    assert!(model.group_named(text::GROUP_PROTECTED).is_none());
    assert!(model.group_named(text::GROUP_REPORT_ONLY).is_none());
    let row = model.item_row(1).expect("Zoe's row");
    assert!(row.other_user && !row.check_visible);
    assert_eq!(row.why, "In Zoe's profile");
    let _ = model.click_row(id(2));
    assert!(!checked(&model, 2));
    let pane = model.detail().expect("pane");
    assert_eq!(pane.notes, [text::note_other_user("Zoe")]);
    assert_eq!(pane.preselect, text::SHOWN_ONLY);
    assert!(!pane.can_keep);
    assert!(model.keep_rule_for_selected().is_none());
}

/// The user's request of 2026-12-02: a plain click ticks or unticks a row and keeps the others;
/// a row that cannot be ticked only comes into the pane.
#[test]
fn a_click_toggles_one_row_and_keeps_the_earlier_picks() {
    let mut broker = Broker::with_rows(vec![
        safe(1, true),
        row(2, Band::Likely, Category::AppFiles, ItemKind::File, false),
        row(3, Band::Likely, Category::Cache, ItemKind::Folder, false),
        row(4, Band::Blocked, Category::AppFiles, ItemKind::File, false),
    ]);
    let mut model = scanned_default(&mut broker);
    let _ = model.click_row(id(2));
    let _ = model.click_row(id(3));
    assert!(checked(&model, 1) && checked(&model, 2) && checked(&model, 3));
    let _ = model.click_row(id(2));
    assert!(checked(&model, 1) && !checked(&model, 2) && checked(&model, 3));
    assert_eq!(model.selected(), Some(&id(2)));
    let _ = model.click_row(id(4));
    assert!(!checked(&model, 4));
    assert_eq!(
        model.selected(),
        Some(&id(4)),
        "it still comes into the pane"
    );
    assert_eq!(model.selected_count(), 2);
}

#[test]
fn the_tidy_up_group_starts_closed_after_the_list_groups() {
    let mut broker = Broker::with_rows(vec![
        safe(1, true),
        marked(
            row(
                2,
                Band::Likely,
                Category::Registration,
                ItemKind::RegistryKey,
                false,
            ),
            TIDY_UP_MARK,
            "Not ticked: new",
        ),
        row(3, Band::Blocked, Category::AppFiles, ItemKind::File, false),
    ]);
    let model = scanned_default(&mut broker);
    let names: Vec<&str> = model.groups().iter().map(|g| g.name.as_str()).collect();
    assert_eq!(
        names,
        [
            text::GROUP_FILES,
            text::GROUP_TIDY_UP,
            text::GROUP_PROTECTED
        ]
    );
    let tidy = &model.groups()[1];
    assert!(!tidy.expanded && !tidy.is_section);
    let rows = model.rows();
    assert!(!rows.contains(&LeftoversRow::Item(1)), "closed at first");
    assert_eq!(model.item(&id(2)).expect("row").why(), text::WHY_TIDY_UP);
}

#[test]
fn report_hints_name_a_settings_page_only_where_one_applies() {
    use purge_rpc::methods::row_mark;
    let cases = [
        (
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Program Files\Vendor",
            Some(ReportHint::Defender),
        ),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{1}",
            Some(ReportHint::Network),
        ),
        (
            r"C:\Users\t\AppData\Local\Apps\2.0\AB\CD\app..tion_1",
            Some(ReportHint::ClickOnce),
        ),
        (
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.x\UserChoice",
            Some(ReportHint::UserChoice),
        ),
        (r"C:\Windows\Installer\{GUID}", Some(ReportHint::Installer)),
        (
            r"C:\Users\t\AppData\Local\Microsoft\WinGet\Links\tool.exe",
            Some(ReportHint::Link),
        ),
        (r"C:\Somewhere\else", None),
    ];
    for (name, want) in cases {
        assert_eq!(ReportHint::of(name), want, "{name}");
    }
    assert!(ReportHint::Defender.settings_uri().is_some());
    assert!(ReportHint::Installer.settings_uri().is_none());
    assert!(ReportHint::Link.settings_uri().is_none());

    let defender = cases[0].0;
    let mut broker = Broker::with_rows(vec![
        marked(
            named(
                row(
                    1,
                    Band::Likely,
                    Category::System,
                    ItemKind::RegistryValue,
                    false,
                ),
                defender,
            ),
            row_mark::REPORT_ONLY,
            "Shown only",
        ),
        // Not report-only: no hint, whatever its name.
        named(
            row(
                2,
                Band::Likely,
                Category::System,
                ItemKind::RegistryValue,
                false,
            ),
            defender,
        ),
    ]);
    let mut model = scanned_default(&mut broker);
    let _ = model.select(id(1));
    let pane = model.detail().expect("pane");
    assert_eq!(pane.hint, Some(text::HINT_DEFENDER));
    assert_eq!(pane.hint_uri, Some("windowsdefender://threatsettings"));
    assert!(!pane.can_keep, "a report-only row is never removed anyway");
    let _ = model.select(id(2));
    let pane = model.detail().expect("pane");
    assert_eq!(pane.hint, None);
    assert!(pane.can_keep);
}

/// M5-UI: an item with trace evidence is "found by watching the uninstaller"; the evidence lines
/// are the policy's own (`purge_model::is_trace_line`).
#[test]
fn a_watched_item_is_found_by_watching_the_uninstaller() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);
    let _ = model.select(id(1));
    let lines = [
        purge_model::TRACED_LINE.to_owned(),
        "The uninstaller removed 14 items from here and left this behind".to_owned(),
    ];
    model.on_explain(
        &id(1),
        Ok(purge_rpc::methods::Explanation {
            candidate_id: id(1),
            evidence: lines.to_vec(),
            blockers: vec![],
        }),
    );
    let detail = model.detail().expect("the pane");
    assert_eq!(
        detail.found_by,
        "Watching the uninstaller · File · the program's files"
    );
    let shown: Vec<&str> = detail.evidence.iter().map(|l| l.text.as_str()).collect();
    assert_eq!(shown, lines.iter().map(String::as_str).collect::<Vec<_>>());
    // Any other evidence leaves it as it was.
    model.on_explain(
        &id(1),
        Ok(purge_rpc::methods::Explanation {
            candidate_id: id(1),
            evidence: vec!["Inside its install folder".to_owned()],
            blockers: vec![],
        }),
    );
    assert_eq!(
        model.detail().expect("the pane").found_by,
        "File · the program's files"
    );
}

// ---- Uninstall step 4: back to review, Skip, the held shortcut ----------------------------------------

#[test]
fn back_to_review_from_the_holder_choice_keeps_the_ticks_and_sends_nothing() {
    use purge_rpc::methods::LockerOffer;
    let mut broker = Broker::with_rows(vec![safe(1, true), safe(2, false)]);
    let mut model = scanned_default(&mut broker);
    model.set_checked(&id(2), true);
    let mut planned = plan("A1B2-C3D4", Vec::new());
    planned.lockers.push(LockerOffer {
        locker: Locker {
            pid: 42,
            name: "Firefox Update Service".into(),
            service: Some("MozillaMaintenance".into()),
        },
        refusal: None,
    });
    model.move_items(RestorePoint::HighRisk);
    assert!(model.on_plan_created(Ok(planned)).is_empty());
    let offers = model.locker_offers().expect("the choice").to_vec();
    assert_eq!(
        text::locker_title(&offers),
        "Firefox Update Service is using a selected file"
    );
    assert_eq!(
        text::locker_fact(&offers[0]),
        "Firefox Update Service · service"
    );
    assert!(model.back_to_review());
    assert_eq!(model.phase(), LeftoversPhase::Review);
    assert!(model.locker_offers().is_none());
    assert!(model.code().is_none());
    assert!(checked(&model, 1) && checked(&model, 2), "the same ticks");
    assert!(!model.back_to_review(), "only from the choice");
    // The review works again: a new Move asks for a new plan.
    let calls = model.click_move();
    assert!(matches!(calls.as_slice(), [LeftoversCall::CreatePlan(_)]));
}

#[test]
fn skip_ends_the_review_with_nothing_moved() {
    let mut broker = Broker::with_rows(vec![safe(1, true)]);
    let mut model = scanned_default(&mut broker);
    assert!(model.skip_review());
    assert_eq!(model.phase(), LeftoversPhase::Empty);
    assert!(model.review_skipped());
    assert_eq!(
        model.empty_panel(),
        Some(("Review skipped", "No items moved during this review."))
    );
    assert!(!model.skip_review(), "once");
}

#[test]
fn a_held_start_menu_shortcut_says_why_and_that_closing_and_retrying_works() {
    assert!(text::boot_move_refused(
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Firefox.lnk"
    ));
    assert!(text::boot_move_refused(
        r"C:\Users\Public\Desktop\Firefox.lnk"
    ));
    assert!(!text::boot_move_refused(
        r"C:\Program Files\Mozilla\firefox.exe"
    ));
    // The per-user Start Menu is not one of them.
    assert!(!text::boot_move_refused(
        r"C:\Users\Ann\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Firefox.lnk"
    ));
    let line = text::held_shared_line(
        r"C:\Users\Public\Desktop\Firefox.lnk",
        &["firefox.exe".to_owned()],
    );
    assert!(line.contains(
        "may not move it at the next restart, because a program running as you could change or replace its folder"
    ));
    assert!(line.contains("Close firefox.exe, then choose Try the held items again."));
    assert!(!line.contains("4242") && !line.contains("other accounts"));
    // With no holder named it never reads "Close still in use".
    let line = text::held_shared_line(r"C:\Users\Public\Desktop\Firefox.lnk", &[]);
    assert!(line.contains("Close the program using it, then choose"));
}

fn group_at(model: &LeftoversModel, n: u64) -> usize {
    let at = model
        .items()
        .iter()
        .position(|i| i.candidate_id == id(n))
        .expect("the item");
    model
        .groups()
        .iter()
        .position(|g| g.items.contains(&at))
        .expect("its group")
}

/// DECISIONS 2026-12-12 (reversing Step 4 fix round 1 (b)): a group box ticks and clears
/// user-data rows and never-preselected suggestions (new scanner, knowledge pack) along with
/// ordinary rows, while keeping them unticked at review start.
#[test]
fn a_group_box_ticks_and_clears_user_data_and_suggestions() {
    use purge_rpc::methods::row_mark;
    let mut broker = Broker::with_rows(vec![
        safe(1, false),
        row(2, Band::Likely, Category::UserData, ItemKind::File, false),
        marked(safe(3, true), row_mark::NEW_SCANNER, "Not ticked: new"),
        marked(safe(4, true), row_mark::KB_PACK, "From a knowledge pack"),
    ]);
    let mut model = scanned_default(&mut broker);
    let g = group_at(&model, 1);
    for n in 2..=4 {
        assert_eq!(group_at(&model, n), g, "one group");
    }
    // Nothing becomes preselected at review start (second guard stays intact).
    for n in 1..=4 {
        assert!(!checked(&model, n), "row {n} starts unticked");
    }
    let head = model.group_header(g, 0).expect("a header");
    assert!(head.tick_enabled && head.tick_tip.is_none());
    assert_eq!(head.eligible, 4);
    assert_eq!(head.checked, Some(false));

    assert_eq!(model.toggle_group(g), GroupTick::Ticked);
    for n in 1..=4 {
        assert!(checked(&model, n), "row {n} ticked by group box");
    }
    assert_eq!(
        model.group_header(g, 0).expect("a header").checked,
        Some(true)
    );

    // Unticking one row puts the group box in the mixed state; clicking ticks all again.
    model.set_checked(&id(2), false);
    assert_eq!(model.group_header(g, 0).expect("a header").checked, None);
    assert_eq!(model.toggle_group(g), GroupTick::Ticked);
    for n in 1..=4 {
        assert!(checked(&model, n), "row {n} ticked again");
    }
    assert_eq!(
        model.group_header(g, 0).expect("a header").checked,
        Some(true)
    );

    // Clicking when all eligible rows are ticked clears every one of them.
    assert_eq!(model.toggle_group(g), GroupTick::Cleared);
    for n in 1..=4 {
        assert!(!checked(&model, n), "row {n} cleared by group box");
    }
    assert_eq!(
        model.group_header(g, 0).expect("a header").checked,
        Some(false)
    );
}

/// DECISIONS 2026-12-12: a group holding only user-data rows has an enabled group box that ticks
/// and clears them, including while collapsed, without preselecting anything at review start.
#[test]
fn a_group_of_only_user_data_rows_ticks_and_clears() {
    let mut broker = Broker::with_rows(vec![
        row(1, Band::Likely, Category::UserData, ItemKind::Folder, false),
        marked(
            row(2, Band::Likely, Category::AppData, ItemKind::File, false),
            "UserData",
            "May hold your own data",
        ),
    ]);
    let mut model = scanned_default(&mut broker);
    let g = group_at(&model, 1);
    assert_eq!(group_at(&model, 2), g);
    assert!(!checked(&model, 1) && !checked(&model, 2));
    assert!(model.group_can_tick(g));
    let head = model.group_header(g, 0).expect("header");
    assert!(head.tick_visible && head.tick_enabled && head.tick_tip.is_none());
    assert_eq!(head.eligible, 2);
    assert_eq!(head.checked, Some(false));

    assert_eq!(model.toggle_group(g), GroupTick::Ticked);
    assert!(checked(&model, 1) && checked(&model, 2));
    assert_eq!(
        model.group_header(g, 0).expect("header").checked,
        Some(true)
    );

    model.set_checked(&id(1), false);
    assert_eq!(model.group_header(g, 0).expect("header").checked, None);

    assert_eq!(model.toggle_group(g), GroupTick::Ticked);
    assert!(checked(&model, 1) && checked(&model, 2));
    assert_eq!(
        model.group_header(g, 0).expect("header").checked,
        Some(true)
    );

    assert_eq!(model.toggle_group(g), GroupTick::Cleared);
    assert!(!checked(&model, 1) && !checked(&model, 2));
    assert_eq!(
        model.group_header(g, 0).expect("header").checked,
        Some(false)
    );

    // Works collapsed too.
    model.toggle_expanded(g);
    assert_eq!(model.toggle_group(g), GroupTick::Ticked);
    assert!(checked(&model, 1) && checked(&model, 2));
    assert_eq!(model.toggle_group(g), GroupTick::Cleared);
    assert!(!checked(&model, 1) && !checked(&model, 2));
}

/// DECISIONS 2026-12-12: a group holding only never-preselected suggestions (`NEW_SCANNER` and
/// `KB_PACK`, with no plain unmarked row) has an enabled group box that ticks and clears them
/// while still never preselecting them at review start.
#[test]
fn a_group_of_only_never_preselected_suggestions_ticks_and_clears() {
    use purge_rpc::methods::row_mark;
    let mut broker = Broker::with_rows(vec![
        marked(
            row(
                1,
                Band::Likely,
                Category::Privacy,
                ItemKind::RegistryKey,
                true,
            ),
            row_mark::NEW_SCANNER,
            "Not ticked: new",
        ),
        marked(
            row(2, Band::Likely, Category::Privacy, ItemKind::File, true),
            row_mark::KB_PACK,
            "From a knowledge pack",
        ),
    ]);
    let mut model = scanned_default(&mut broker);
    let g = model.group_named(text::GROUP_PRIVACY).expect("privacy");
    for n in 1..=2 {
        assert!(!checked(&model, n), "suggestion {n} starts unticked");
    }
    assert!(model.group_can_tick(g));
    let head = model.group_header(g, 0).expect("header");
    assert!(head.tick_visible && head.tick_enabled && head.tick_tip.is_none());
    assert_eq!(head.eligible, 2);
    assert_eq!(head.checked, Some(false));

    assert_eq!(model.toggle_group(g), GroupTick::Ticked);
    for n in 1..=2 {
        assert!(checked(&model, n), "suggestion {n} ticked");
    }
    assert_eq!(
        model.group_header(g, 0).expect("header").checked,
        Some(true)
    );

    assert_eq!(model.toggle_group(g), GroupTick::Cleared);
    for n in 1..=2 {
        assert!(!checked(&model, n), "suggestion {n} cleared");
    }
    assert_eq!(
        model.group_header(g, 0).expect("header").checked,
        Some(false)
    );
}

/// Round 2 #1: the group header's `checked` state is computed over the full eligible set
/// (`group_eligible`), hidden weak matches included:
/// - ticked visible rows beside a hidden weak match show mixed (`None`), never `Some(true)`;
/// - a box showing `Some(true)` always clears in one click;
/// - zero visible eligible rows beside a hidden weak match stay enabled/unchecked and reveal first.
#[test]
fn group_header_checked_always_clears_in_one_click_and_hidden_weak_shows_mixed() {
    let mut broker = Broker::with_rows(vec![
        safe(1, true),
        row(2, Band::Weak, Category::AppFiles, ItemKind::File, false),
        named(
            row(
                3,
                Band::Safe,
                Category::Registration,
                ItemKind::RegistryKey,
                true,
            ),
            r"HKCU\Software\OnlyKeptWithWeak",
        ),
        row(
            4,
            Band::Weak,
            Category::Registration,
            ItemKind::RegistryKey,
            false,
        ),
    ]);
    let options = LeftoversOptions {
        keep: keep(&[(ItemKind::RegistryKey, r"HKCU\Software\OnlyKeptWithWeak")]),
        ..LeftoversOptions::default()
    };
    let mut model = scanned(&mut broker, options, false);

    // Group 1 ("Files & folders"): visible Safe row is ticked, hidden Weak row is unticked.
    let files = model.group_named(text::GROUP_FILES).expect("files");
    assert!(checked(&model, 1) && !checked(&model, 2));
    let head = model.group_header(files, 1).expect("header");
    assert!(head.tick_enabled && head.tick_tip.is_none());
    assert_eq!(head.eligible, 2);
    assert_eq!(
        head.checked, None,
        "ticked visible row beside a hidden weak match must show mixed, not checked"
    );
    // Click 1 reveals without ticking anything; state stays mixed.
    assert_eq!(model.toggle_group(files), GroupTick::Revealed(1));
    assert!(model.weak_shown(files));
    assert!(checked(&model, 1) && !checked(&model, 2));
    assert_eq!(model.group_header(files, 0).expect("header").checked, None);
    // Click 2 ticks all eligible rows -> checked.
    assert_eq!(model.toggle_group(files), GroupTick::Ticked);
    assert!(checked(&model, 1) && checked(&model, 2));
    assert_eq!(
        model.group_header(files, 0).expect("header").checked,
        Some(true)
    );
    // Click 3: a box showing `Some(true)` ALWAYS clears in one click.
    assert_eq!(model.toggle_group(files), GroupTick::Cleared);
    assert!(!checked(&model, 1) && !checked(&model, 2));
    assert_eq!(
        model.group_header(files, 0).expect("header").checked,
        Some(false)
    );

    // Group 2 ("Registry"): zero visible eligible rows (only Kept row 3 visible), 1 hidden weak
    // row (4) -> enabled, unchecked, first click reveals, second ticks, third clears in one click.
    let reg = model.group_named(text::GROUP_REGISTRY).expect("registry");
    let head = model.group_header(reg, 1).expect("header");
    assert!(head.tick_visible && head.tick_enabled && head.tick_tip.is_none());
    assert_eq!(head.eligible, 1);
    assert_eq!(head.checked, Some(false));
    assert_eq!(model.toggle_group(reg), GroupTick::Revealed(1));
    assert!(model.weak_shown(reg));
    assert!(!checked(&model, 3) && !checked(&model, 4));
    assert_eq!(
        model.group_header(reg, 0).expect("header").checked,
        Some(false)
    );
    assert_eq!(model.toggle_group(reg), GroupTick::Ticked);
    assert!(!checked(&model, 3) && checked(&model, 4));
    assert_eq!(
        model.group_header(reg, 0).expect("header").checked,
        Some(true)
    );
    assert_eq!(model.toggle_group(reg), GroupTick::Cleared);
    assert!(!checked(&model, 3) && !checked(&model, 4));
    assert_eq!(
        model.group_header(reg, 0).expect("header").checked,
        Some(false)
    );
}

/// Round 2 #1: hidden weak user-data and `NEW_SCANNER`/`KB_PACK` rows reveal first with nothing
/// ticked, then tick and clear normally.
#[test]
fn hidden_weak_user_data_and_suggestion_rows_reveal_first_with_nothing_ticked() {
    use purge_rpc::methods::row_mark;
    let mut broker = Broker::with_rows(vec![
        row(1, Band::Likely, Category::UserData, ItemKind::File, false),
        row(2, Band::Weak, Category::UserData, ItemKind::File, false),
        marked(
            row(3, Band::Likely, Category::Privacy, ItemKind::File, false),
            row_mark::NEW_SCANNER,
            "Not ticked: new",
        ),
        marked(
            row(4, Band::Weak, Category::Privacy, ItemKind::File, false),
            row_mark::NEW_SCANNER,
            "Not ticked: new",
        ),
        marked(
            row(5, Band::Weak, Category::Privacy, ItemKind::File, false),
            row_mark::KB_PACK,
            "From a knowledge pack",
        ),
    ]);
    let mut model = scanned_default(&mut broker);

    // User-data group: user ticks the visible user-data row; hidden weak user-data row keeps the
    // header mixed and forces reveal first with nothing newly ticked.
    let files = model.group_named(text::GROUP_FILES).expect("files");
    model.set_checked(&id(1), true);
    assert_eq!(model.group_header(files, 1).expect("header").checked, None);
    assert_eq!(model.toggle_group(files), GroupTick::Revealed(1));
    assert!(model.weak_shown(files));
    assert!(checked(&model, 1) && !checked(&model, 2));
    assert_eq!(model.group_header(files, 0).expect("header").checked, None);
    assert_eq!(model.toggle_group(files), GroupTick::Ticked);
    assert!(checked(&model, 1) && checked(&model, 2));
    assert_eq!(
        model.group_header(files, 0).expect("header").checked,
        Some(true)
    );
    assert_eq!(model.toggle_group(files), GroupTick::Cleared);
    assert!(!checked(&model, 1) && !checked(&model, 2));

    // Suggestions-only group with hidden weak NEW_SCANNER and KB_PACK rows: first click reveals
    // both weak suggestions and ticks nothing.
    let privacy = model.group_named(text::GROUP_PRIVACY).expect("privacy");
    let head = model.group_header(privacy, 2).expect("header");
    assert!(head.tick_enabled && head.eligible == 3 && head.checked == Some(false));
    assert_eq!(model.toggle_group(privacy), GroupTick::Revealed(2));
    assert!(model.weak_shown(privacy));
    for n in 3..=5 {
        assert!(!checked(&model, n), "reveal must tick nothing (row {n})");
    }
    assert_eq!(model.toggle_group(privacy), GroupTick::Ticked);
    for n in 3..=5 {
        assert!(checked(&model, n), "second click ticks row {n}");
    }
    assert_eq!(
        model.group_header(privacy, 0).expect("header").checked,
        Some(true)
    );
    assert_eq!(model.toggle_group(privacy), GroupTick::Cleared);
    for n in 3..=5 {
        assert!(!checked(&model, n), "third click clears row {n}");
    }
}

/// Round 2 #3: a rescan that turns previously group-ticked user-data or suggestion rows
/// ineligible (Protected / Report-only) unticks them and updates the group's eligible set while
/// preserving ticks on rows that remain selectable.
#[test]
fn rescan_unticks_group_ticked_user_data_and_suggestion_rows_that_become_ineligible() {
    use purge_rpc::methods::row_mark;
    let mut broker = Broker::with_rows(vec![
        row(1, Band::Likely, Category::UserData, ItemKind::File, false),
        marked(safe(2, false), row_mark::NEW_SCANNER, "Not ticked: new"),
        marked(safe(3, false), row_mark::KB_PACK, "From a knowledge pack"),
    ]);
    let mut model = scanned_default(&mut broker);
    let files = model.group_named(text::GROUP_FILES).expect("files");
    assert_eq!(model.toggle_group(files), GroupTick::Ticked);
    for n in 1..=3 {
        assert!(checked(&model, n));
    }

    // Rescan: user-data row 1 becomes Protected (Blocked), new-scanner row 2 becomes Report-only,
    // kb-pack row 3 stays selectable.
    broker.rows = vec![
        row(1, Band::Blocked, Category::UserData, ItemKind::File, false),
        marked(
            marked(safe(2, false), row_mark::NEW_SCANNER, "Not ticked: new"),
            row_mark::REPORT_ONLY,
            "Shown only",
        ),
        marked(safe(3, false), row_mark::KB_PACK, "From a knowledge pack"),
    ];
    let calls = model.rescan();
    broker.run(&mut model, calls);

    assert!(!checked(&model, 1), "now-Protected user-data row unticked");
    assert!(
        !checked(&model, 2),
        "now-Report-only suggestion row unticked"
    );
    assert!(checked(&model, 3), "still-eligible suggestion keeps tick");
    let files = model.group_named(text::GROUP_FILES).expect("files");
    assert_eq!(model.group_eligible(files).len(), 1);
    assert_eq!(
        model.group_header(files, 0).expect("header").checked,
        Some(true)
    );
    assert_eq!(model.toggle_group(files), GroupTick::Cleared);
    assert!(!checked(&model, 3));

    let prot = model.group_named(text::GROUP_PROTECTED).expect("protected");
    let rep = model
        .group_named(text::GROUP_REPORT_ONLY)
        .expect("report only");
    assert_eq!(model.toggle_group(prot), GroupTick::Nothing);
    assert_eq!(model.toggle_group(rep), GroupTick::Nothing);
    assert!(!checked(&model, 1) && !checked(&model, 2));
}

/// Round 2 #3: when an assistant warning unticks a user-data row, ticking the group box re-ticks
/// it and removes it from `assist_unticked` so "Tick again" / the assistant-unticked reason no
/// longer apply.
#[test]
fn group_box_reticks_assistant_unticked_user_data_row_and_clears_assist_unticked() {
    let mut broker = Broker::with_rows(vec![
        safe(1, false),
        row(2, Band::Likely, Category::UserData, ItemKind::File, false),
    ]);
    let mut model = scanned_default(&mut broker);
    let files = model.group_named(text::GROUP_FILES).expect("files");
    assert_eq!(model.toggle_group(files), GroupTick::Ticked);
    assert!(checked(&model, 1) && checked(&model, 2));

    assert!(model.assist_untick(&id(2)));
    assert!(!checked(&model, 2));
    assert!(model.assist_can_retick(&id(2)));
    assert_eq!(
        model
            .unticked_reasons(model.item(&id(2)).expect("user data"))
            .first()
            .copied(),
        Some(text::ASSISTANT_UNTICKED)
    );
    assert_eq!(model.group_header(files, 0).expect("header").checked, None);

    // Re-ticking via the group box ticks row 2 and drops it directly from `assist_unticked`.
    assert_eq!(model.toggle_group(files), GroupTick::Ticked);
    assert!(checked(&model, 2));
    assert!(
        !model.assist_unticked.contains(&id(2)),
        "toggle_group must remove the re-ticked user-data row from assist_unticked"
    );
    assert!(!model.assist_can_retick(&id(2)));
    assert!(!model.assist_undo_untick(&id(2)));
    assert!(
        !model
            .unticked_reasons(model.item(&id(2)).expect("user data"))
            .contains(&text::ASSISTANT_UNTICKED)
    );
}

/// DECISIONS 2026-12-12 + DECISIONS 330: a mixed group with user-data, suggestion and ineligible
/// rows (kept, refused) plus Protected/ReportOnly/OtherUsers/TidyUp still excludes every
/// ineligible row, computes mixed/all over the new eligible set, and keeps zero-eligible groups
/// disabled with their reason.
#[test]
fn a_mixed_group_excludes_ineligible_rows_and_computes_state_over_eligible_set() {
    use purge_rpc::methods::row_mark;
    let mut broker = Broker::with_rows(vec![
        safe(1, true),
        row(2, Band::Likely, Category::UserData, ItemKind::File, false),
        marked(safe(3, false), row_mark::NEW_SCANNER, "Not ticked: new"),
        named(safe(4, true), r"C:\kept-in-files"),
        row(5, Band::Blocked, Category::AppFiles, ItemKind::File, false),
        marked(safe(6, true), row_mark::REPORT_ONLY, "Shown only"),
        other_user(7, "Alex"),
        marked(safe(8, true), TIDY_UP_MARK, "Tidy-up"),
        named(
            row(
                9,
                Band::Safe,
                Category::Registration,
                ItemKind::RegistryKey,
                true,
            ),
            r"HKCU\Software\OnlyKept",
        ),
    ]);
    let options = LeftoversOptions {
        keep: keep(&[
            (ItemKind::File, r"C:\kept-in-files"),
            (ItemKind::RegistryKey, r"HKCU\Software\OnlyKept"),
        ]),
        ..LeftoversOptions::default()
    };
    let mut model = scanned(&mut broker, options, false);

    // "Files & folders" has 3 eligible rows (Safe 1, UserData 2, NewScanner 3) and 1 Kept row (4).
    let files = model.group_named(text::GROUP_FILES).expect("files");
    assert_eq!(model.group_eligible(files).len(), 3);
    let head = model.group_header(files, 0).expect("header");
    assert!(head.tick_enabled && head.tick_tip.is_none());
    assert_eq!(
        head.checked, None,
        "mixed: Safe ticked while UserData and NewScanner unticked"
    );

    // Ticking the group ticks all 3 eligible rows and leaves Kept (4) unticked; header is checked
    // (Kept is excluded from the mixed/all computation).
    assert_eq!(model.toggle_group(files), GroupTick::Ticked);
    assert!(checked(&model, 1) && checked(&model, 2) && checked(&model, 3));
    assert!(!checked(&model, 4), "kept row stays unticked");
    assert_eq!(
        model.group_header(files, 0).expect("header").checked,
        Some(true)
    );

    // Unticking the NewScanner suggestion alone makes the group mixed again.
    model.set_checked(&id(3), false);
    assert_eq!(model.group_header(files, 0).expect("header").checked, None);

    // Ticking again restores all 3, then clearing empties all 3.
    assert_eq!(model.toggle_group(files), GroupTick::Ticked);
    assert_eq!(
        model.group_header(files, 0).expect("header").checked,
        Some(true)
    );
    assert_eq!(model.toggle_group(files), GroupTick::Cleared);
    assert!(!checked(&model, 1) && !checked(&model, 2) && !checked(&model, 3));
    assert_eq!(
        model.group_header(files, 0).expect("header").checked,
        Some(false)
    );

    // A List group with zero eligible rows (only Kept row 9) stays disabled with its reason.
    let reg = model.group_named(text::GROUP_REGISTRY).expect("registry");
    let head = model.group_header(reg, 0).expect("header");
    assert!(head.tick_visible && !head.tick_enabled);
    assert_eq!(head.tick_tip, Some("Nothing in this group can be selected"));
    assert_eq!(model.toggle_group(reg), GroupTick::Nothing);
    assert!(!checked(&model, 9));

    // Protected, ReportOnly, OtherUsers and TidyUp sections stay excluded.
    for (name, tip, visible) in [
        (
            text::GROUP_PROTECTED,
            Some("Protected items cannot be selected"),
            true,
        ),
        (
            text::GROUP_REPORT_ONLY,
            Some("Report-only items are shown, never removed"),
            true,
        ),
        (
            text::GROUP_OTHER_USERS,
            Some("Other users' items are shown, never removed"),
            true,
        ),
        (
            text::GROUP_TIDY_UP,
            Some("Nothing in this group can be selected"),
            false,
        ),
    ] {
        let g = model.group_named(name).expect(name);
        let h = model.group_header(g, 0).expect("header");
        assert_eq!(h.tick_visible, visible, "{name} tick_visible");
        assert!(!h.tick_enabled, "{name} tick_enabled");
        assert_eq!(h.tick_tip, tip, "{name} tick_tip");
        assert_eq!(model.toggle_group(g), GroupTick::Nothing, "{name}");
    }
    for n in 5..=8 {
        assert!(!checked(&model, n), "row {n} stayed unticked");
    }

    // A row refused by `plan.create` leaves the eligible set and never prevents `Some(true)`.
    model.set_checked(&id(1), true);
    broker.create_plan = Box::new(|| {
        Err(rpc(
            ErrorData::PlanRefused {
                refusals: vec![Refusal {
                    candidate_id: Some(id(1)),
                    reason: "cannot be quarantined".into(),
                }],
            },
            "refused",
        ))
    });
    moved(&mut broker, &mut model);
    assert!(model.item(&id(1)).expect("refused").refused);
    assert_eq!(model.group_eligible(files).len(), 2);
    assert_eq!(model.toggle_group(files), GroupTick::Ticked);
    assert!(!checked(&model, 1), "refused row stays unticked");
    assert!(checked(&model, 2) && checked(&model, 3));
    assert!(!checked(&model, 4), "kept row stays unticked");
    assert_eq!(
        model.group_header(files, 0).expect("header").checked,
        Some(true)
    );
}

/// Review F4b: revealing weak matches in one group does not let another group's box tick its
/// weak rows unseen: each group's first click reveals its own.
#[test]
fn weak_matches_are_revealed_group_by_group() {
    let mut broker = Broker::with_rows(vec![
        safe(1, false),
        row(2, Band::Weak, Category::AppFiles, ItemKind::File, false),
        row(
            3,
            Band::Safe,
            Category::AppFiles,
            ItemKind::RegistryKey,
            false,
        ),
        row(
            4,
            Band::Weak,
            Category::AppFiles,
            ItemKind::RegistryKey,
            false,
        ),
    ]);
    let mut model = scanned_default(&mut broker);
    let (a, b) = (group_at(&model, 1), group_at(&model, 3));
    assert_ne!(a, b);
    assert_eq!(model.toggle_group(a), GroupTick::Revealed(1));
    assert!(model.weak_shown(a) && !model.weak_shown(b));
    assert_eq!(model.hidden_count(b), 1);
    assert_eq!(model.toggle_group(b), GroupTick::Revealed(1));
    assert!(
        !checked(&model, 3) && !checked(&model, 4),
        "nothing ticked unseen"
    );
    assert_eq!(model.toggle_group(b), GroupTick::Ticked);
    assert!(checked(&model, 3) && checked(&model, 4));
    // Hiding weak matches again hides every group's and unticks them.
    model.toggle_weak();
    model.toggle_weak();
    assert!(!model.weak_shown(a) && !model.weak_shown(b));
    assert!(!checked(&model, 4));
}

/// Review 2 F1: a row found by the watch of the uninstaller carries no mark on its row, so the
/// group box's eligibility never depends on evidence loaded later: inspecting it (its trace line
/// arriving) changes nothing.
#[test]
fn inspecting_a_traced_row_never_changes_the_group_box() {
    let mut broker = Broker::with_rows(vec![safe(1, false), safe(2, false)]);
    let mut model = scanned_default(&mut broker);
    let g = group_at(&model, 2);
    let before = model.group_eligible(g);
    let header = model.group_header(g, 0).expect("a header").checked;
    let _ = model.select(id(2));
    model.on_explain(
        &id(2),
        Ok(purge_rpc::methods::Explanation {
            candidate_id: id(2),
            evidence: vec![purge_model::TRACED_LINE.to_owned()],
            blockers: vec![],
        }),
    );
    assert_eq!(model.group_eligible(g), before);
    assert_eq!(model.group_header(g, 0).expect("a header").checked, header);
}

/// Review 2 F3: a group's reveal of its weak matches is kept by the group's name, so a regroup
/// (a keep rule that protects a row) never hands it to another group.
#[test]
fn a_weak_reveal_follows_its_group_through_a_regroup() {
    let mut broker = Broker::with_rows(vec![
        named(
            row(1, Band::Safe, Category::AppFiles, ItemKind::Folder, false),
            r"C:\Vendor",
        ),
        named(
            row(2, Band::Weak, Category::AppFiles, ItemKind::File, false),
            r"C:\Vendor\a.bin",
        ),
        row(
            3,
            Band::Safe,
            Category::AppFiles,
            ItemKind::RegistryKey,
            false,
        ),
        row(
            4,
            Band::Weak,
            Category::AppFiles,
            ItemKind::RegistryKey,
            false,
        ),
    ]);
    let mut model = scanned_default(&mut broker);
    let b = group_at(&model, 3);
    let b_name = model.groups()[b].name.clone();
    let a_name = model.groups()[group_at(&model, 1)].name.clone();
    assert_ne!(a_name, b_name);
    assert_eq!(model.toggle_group(b), GroupTick::Revealed(1));
    assert_eq!(model.toggle_group(b), GroupTick::Ticked);
    assert!(checked(&model, 4));
    // Keeping the file protects its folder: the groups are made again.
    let version = model.list_version();
    model.set_keep_rules(keep(&[(ItemKind::File, r"C:\Vendor\a.bin")]));
    assert!(model.item(&id(1)).expect("row").is_protected());
    assert_ne!(model.list_version(), version);
    let by_name = |m: &LeftoversModel, n: &str| m.groups().iter().position(|g| g.name == n);
    let b = by_name(&model, &b_name).expect("its group");
    assert!(model.weak_shown(b), "the reveal stays with its group");
    assert!(checked(&model, 4));
    if let Some(a) = by_name(&model, &a_name) {
        assert!(!model.weak_shown(a), "and never moves to another");
    }
}
