//! The records card over a fake broker (docs/M4_PLAN.md package 7): progress, cancel, a failed
//! program listed, the state line, the "not available yet" answer, and the one-time bar.

use super::*;
use purge_model::FileTime;
use purge_rpc::error::ErrorObject;
use purge_rpc::frame::RequestId;
use purge_rpc::methods::ProgramRef;
use purge_rpc::table::Method;

fn id(text: &str) -> ProgramId {
    text.parse().expect("a program id")
}

fn program(name: &str) -> ProgramRef {
    ProgramRef {
        program_id: id(&format!("HKLM|64|{name}")),
        name: name.to_owned(),
    }
}

/// 28 Nov 2026 12:00 UTC.
const NOV_28: FileTime = FileTime(134_403_408_000_000_000);

fn clock() -> Clock {
    Clock::utc(Clock::add_days(NOV_28, 1.0))
}

/// What the fake broker does: the programs it records, the one it cannot, and whether it stops
/// (`$/cancel`) after `stop_after` programs.
struct Broker {
    programs: Vec<ProgramRef>,
    failing: Option<usize>,
    stop_after: Option<usize>,
    /// The calls the model asked for, in order.
    calls: Vec<RecordsCall>,
    recorded_before: u32,
}

impl Broker {
    fn new(names: &[&str]) -> Self {
        Self {
            programs: names.iter().map(|n| program(n)).collect(),
            failing: None,
            stop_after: None,
            calls: Vec::new(),
            recorded_before: 0,
        }
    }

    /// Runs the model's calls to the end, as the UI would, cancelling after `stop_after`
    /// progress lines.
    fn pump(&mut self, m: &mut RecordsModel, calls: Vec<RecordsCall>) {
        let mut queue = calls;
        while !queue.is_empty() {
            let call = queue.remove(0);
            self.calls.push(call.clone());
            let next = match call {
                RecordsCall::Launch => m.on_launch(BrokerLaunch::started()),
                RecordsCall::Refresh => {
                    let total = self.programs.len() as u64;
                    let mut stopped = false;
                    for (k, p) in self.programs.clone().iter().enumerate() {
                        if self.stop_after == Some(k) {
                            let c = m.cancel();
                            self.calls.extend(c);
                            stopped = true;
                            break;
                        }
                        m.on_progress(&Progress {
                            request: RequestId(1),
                            program_id: Some(p.program_id.clone()),
                            phase: format!("Recording {} of {total}: {}", k + 1, p.name),
                            done: k as u64,
                            total: Some(total),
                            grace_wait_secs: None,
                        });
                    }
                    if stopped {
                        // The client answers a cancelled call itself.
                        m.on_refreshed(Err(CallError::Cancelled))
                    } else {
                        let failed: Vec<RefreshFailure> = self
                            .failing
                            .map(|k| RefreshFailure {
                                program: self.programs[k].clone(),
                                reason: "It could not be read: access denied".into(),
                            })
                            .into_iter()
                            .collect();
                        let recorded = self.programs.len() as u32 - failed.len() as u32;
                        m.on_refreshed(Ok(RefreshResult {
                            recorded: recorded - self.recorded_before.min(recorded),
                            unchanged: self.recorded_before.min(recorded),
                            failed,
                            removed: 0,
                            cancelled: false,
                            warnings: Vec::new(),
                        }))
                    }
                }
                RecordsCall::State => {
                    let programs = self.programs.len() as u32;
                    let recorded = match (self.stop_after, self.failing) {
                        (Some(k), _) => k as u32,
                        (None, Some(_)) => programs - 1,
                        (None, None) => programs,
                    };
                    m.on_state(Ok(FingerprintState {
                        programs,
                        recorded,
                        last: Some(NOV_28),
                    }))
                }
                RecordsCall::Cancel | RecordsCall::CloseBroker => vec![],
            };
            queue.extend(next);
        }
    }
}

fn model() -> RecordsModel {
    RecordsModel::new(|p: &ProgramId| !p.to_string().ends_with("Slack"), false)
}

fn not_available(method: Method) -> CallError {
    let e = ErrorObject::not_available_yet(method);
    CallError::Rpc(e)
}

#[test]
fn before_any_run_the_line_counts_what_the_probe_finds() {
    let mut m = model();
    assert_eq!(m.state_line(&clock()), text::NOT_COUNTED);
    let ids = [id("HKLM|64|Git"), id("HKLM|64|Slack"), id("HKLM|64|7-Zip")];
    m.on_inventory(ids.iter());
    assert_eq!(m.state_line(&clock()), "2 of 3 programs recorded");
    assert!(m.can_record() && !m.can_cancel());
    assert_eq!(m.progress_text(), None);
}

#[test]
fn record_now_asks_for_the_broker_then_records_with_its_progress() {
    let mut m = model();
    let calls = m.record_now();
    assert_eq!(calls, vec![RecordsCall::Launch]);
    assert_eq!(m.phase(), RecordsPhase::Starting);
    assert_eq!(m.progress_text().as_deref(), Some(text::WAITING_PROMPT));
    assert!(!m.can_record(), "one run at a time");
    assert!(m.record_now().is_empty());

    assert_eq!(
        m.on_launch(BrokerLaunch::started()),
        vec![RecordsCall::Refresh]
    );
    assert!(m.can_cancel());
    assert_eq!(m.progress_text().as_deref(), Some(text::STARTING));
    m.on_progress(&Progress {
        request: RequestId(1),
        program_id: None,
        phase: "Recording 37 of 151: Git".into(),
        done: 36,
        total: Some(151),
        grace_wait_secs: None,
    });
    assert_eq!(
        m.progress_text().as_deref(),
        Some("Recording 37 of 151: Git")
    );
    let f = m.progress_fraction().expect("a fraction");
    assert!((f - 36.0 / 151.0).abs() < 1e-6);
}

#[test]
fn a_whole_run_ends_with_the_brokers_count_and_its_date_and_gives_the_broker_back() {
    let mut b = Broker::new(&["7-Zip", "Git", "Notepad++"]);
    b.recorded_before = 1;
    let mut m = model();
    let calls = m.record_now();
    b.pump(&mut m, calls);
    assert_eq!(
        b.calls,
        vec![
            RecordsCall::Launch,
            RecordsCall::Refresh,
            RecordsCall::State,
            RecordsCall::CloseBroker
        ]
    );
    assert_eq!(m.phase(), RecordsPhase::Idle);
    assert_eq!(
        m.state_line(&clock()),
        "3 of 3 programs recorded \u{b7} last on 28 Nov"
    );
    let bar = m.notice().expect("a bar");
    assert_eq!(bar.severity, Severity::Success);
    assert_eq!(bar.title, "Recorded 2 programs.");
    assert_eq!(bar.message, "1 was recorded already and had not changed.");
    assert!(m.failed().is_empty());
}

#[test]
fn a_program_that_could_not_be_recorded_is_listed_with_its_reason() {
    let mut b = Broker::new(&["7-Zip", "Git", "Notepad++"]);
    b.failing = Some(1);
    let mut m = model();
    let calls = m.record_now();
    b.pump(&mut m, calls);
    assert_eq!(m.failed().len(), 1);
    assert_eq!(
        m.failed_lines(),
        vec!["Git: It could not be read: access denied".to_owned()]
    );
    let bar = m.notice().expect("a bar");
    assert_eq!(bar.severity, Severity::Warning);
    assert!(
        bar.message
            .contains("1 could not be recorded; it is listed below.")
    );
    assert_eq!(
        m.state_line(&clock()),
        "2 of 3 programs recorded \u{b7} last on 28 Nov"
    );
}

#[test]
fn many_failed_programs_are_listed_up_to_five_then_counted() {
    let mut m = model();
    m.record_now();
    m.on_launch(BrokerLaunch::started());
    let failed = (0..8)
        .map(|k| RefreshFailure {
            program: program(&format!("P{k}")),
            reason: "Purge's record store is full.".into(),
        })
        .collect();
    m.on_refreshed(Ok(RefreshResult {
        recorded: 0,
        unchanged: 0,
        failed,
        removed: 3,
        cancelled: false,
        warnings: Vec::new(),
    }));
    let lines = m.failed_lines();
    assert_eq!(lines.len(), MAX_FAILED_SHOWN + 1);
    assert_eq!(lines.last().map(String::as_str), Some("and 3 more"));
    let bar = m.notice().expect("a bar");
    assert_eq!(bar.title, "Nothing new to record.");
    assert!(bar.message.contains("8 could not be recorded"));
    assert!(bar.message.contains("3 old records"));
}

#[test]
fn the_runs_own_warnings_are_listed_and_make_the_bar_a_warning() {
    let mut m = model();
    m.record_now();
    m.on_launch(BrokerLaunch::started());
    let walk = "harvest: the shared reference walk passed its memory cap; each program was walked \
                on its own";
    m.on_refreshed(Ok(RefreshResult {
        recorded: 4,
        unchanged: 1,
        failed: vec![],
        removed: 0,
        cancelled: false,
        warnings: vec![Warning {
            code: "refresh_run".into(),
            message: walk.into(),
        }],
    }));
    assert_eq!(m.warning_lines(), vec![walk.to_owned()]);
    assert_eq!(m.warnings().len(), 1);
    let bar = m.notice().expect("a bar");
    assert_eq!(bar.title, "Recorded 4 programs.");
    assert_eq!(
        bar.severity,
        Severity::Warning,
        "a run that warns is not a plain success"
    );
    assert!(m.failed_lines().is_empty());
    assert_eq!(text::warnings_header(1), "Notes of the run (1)");

    // A new run starts with none; seven are listed up to five, then counted.
    m.on_state(Ok(FingerprintState {
        programs: 5,
        recorded: 4,
        last: Some(NOV_28),
    }));
    m.record_now();
    m.on_launch(BrokerLaunch::started());
    assert!(
        m.warning_lines().is_empty(),
        "the last run's notes go with it"
    );
    m.on_refreshed(Ok(RefreshResult {
        recorded: 0,
        unchanged: 5,
        failed: vec![],
        removed: 0,
        cancelled: false,
        warnings: (0..7)
            .map(|k| Warning {
                code: "refresh_run".into(),
                message: format!("note {k}"),
            })
            .collect(),
    }));
    let lines = m.warning_lines();
    assert_eq!(lines.len(), MAX_FAILED_SHOWN + 1);
    assert_eq!(lines.last().map(String::as_str), Some("and 2 more"));
}

#[test]
fn a_run_without_warnings_is_a_success() {
    let mut m = model();
    m.record_now();
    m.on_launch(BrokerLaunch::started());
    m.on_refreshed(Ok(RefreshResult {
        recorded: 2,
        unchanged: 0,
        failed: vec![],
        removed: 0,
        cancelled: false,
        warnings: Vec::new(),
    }));
    assert_eq!(m.notice().map(|b| b.severity), Some(Severity::Success));
    assert!(m.warning_lines().is_empty());
}

#[test]
fn cancel_stops_the_run_keeps_what_was_recorded_and_reads_the_count() {
    let mut b = Broker::new(&["7-Zip", "Git", "Notepad++", "VLC"]);
    b.stop_after = Some(2);
    let mut m = model();
    let calls = m.record_now();
    b.pump(&mut m, calls);
    assert_eq!(
        b.calls,
        vec![
            RecordsCall::Launch,
            RecordsCall::Refresh,
            RecordsCall::Cancel,
            RecordsCall::State,
            RecordsCall::CloseBroker
        ]
    );
    let bar = m.notice().expect("a bar");
    assert_eq!(bar.title, text::STOPPED_TITLE);
    assert_eq!(m.phase(), RecordsPhase::Idle);
    assert_eq!(
        m.state_line(&clock()),
        "2 of 4 programs recorded \u{b7} last on 28 Nov"
    );
    assert!(m.can_record(), "Record now is offered again");
}

#[test]
fn cancel_is_only_for_a_running_refresh_and_is_sent_once() {
    let mut m = model();
    assert!(m.cancel().is_empty(), "nothing runs");
    m.record_now();
    assert!(
        m.cancel().is_empty(),
        "the prompt is up: nothing to cancel yet"
    );
    m.on_launch(BrokerLaunch::started());
    assert_eq!(m.cancel(), vec![RecordsCall::Cancel]);
    assert_eq!(m.progress_text().as_deref(), Some(text::STOPPING));
    assert!(m.cancel().is_empty(), "sent once");
}

#[test]
fn a_result_that_says_cancelled_is_a_stop_too() {
    let mut m = model();
    m.record_now();
    m.on_launch(BrokerLaunch::started());
    let calls = m.on_refreshed(Ok(RefreshResult {
        recorded: 3,
        unchanged: 0,
        failed: vec![],
        removed: 0,
        cancelled: true,
        warnings: Vec::new(),
    }));
    assert_eq!(calls, vec![RecordsCall::State]);
    assert_eq!(
        m.notice().map(|b| b.title.as_str()),
        Some(text::STOPPED_TITLE)
    );
}

#[test]
fn a_broker_without_recording_says_not_available_yet_in_a_bar_and_the_line() {
    let mut m = model();
    m.record_now();
    m.on_launch(BrokerLaunch::started());
    let calls = m.on_refreshed(Err(not_available(Method::FingerprintsRefresh)));
    assert_eq!(calls, vec![RecordsCall::CloseBroker]);
    assert!(m.unavailable());
    let bar = m.notice().expect("a bar");
    assert_eq!(bar.severity, Severity::Informational);
    assert_eq!(bar.title, text::NOT_AVAILABLE_TITLE);
    assert!(bar.message.contains("not available yet in this version"));
    assert_eq!(m.state_line(&clock()), text::STATE_NOT_AVAILABLE);
    assert_eq!(m.phase(), RecordsPhase::Idle);
}

#[test]
fn another_error_is_a_failure_bar_and_a_link_that_ended_closes_nothing() {
    let mut m = model();
    m.record_now();
    m.on_launch(BrokerLaunch::started());
    let calls = m.on_refreshed(Err(CallError::rpc(
        ErrorData::Runtime {
            message: "the store is not admin-only".into(),
            refused: None,
            level: None,
        },
        "runtime",
    )));
    assert_eq!(calls, vec![RecordsCall::CloseBroker]);
    assert_eq!(
        m.notice().map(|b| b.title.as_str()),
        Some(text::FAILED_TITLE)
    );
    assert!(!m.unavailable());

    m.record_now();
    m.on_launch(BrokerLaunch::started());
    let calls = m.on_refreshed(Err(CallError::link("The pipe broke.", false)));
    assert!(calls.is_empty(), "the link is gone already");
    let bar = m.notice().expect("a bar");
    assert_eq!(bar.title, text::ENDED_TITLE);
    assert!(bar.message.starts_with("The pipe broke. What was recorded"));
}

#[test]
fn a_broker_that_ends_mid_run_is_said_and_frees_the_card() {
    let mut m = model();
    m.record_now();
    m.on_launch(BrokerLaunch::started());
    m.on_broker_ended();
    assert_eq!(m.phase(), RecordsPhase::Idle);
    assert_eq!(
        m.notice().map(|b| b.title.as_str()),
        Some(text::ENDED_TITLE)
    );
    // Its late answer changes nothing.
    assert!(
        m.on_refreshed(Err(CallError::link("gone", false)))
            .is_empty()
    );
    assert!(m.can_record());
}

#[test]
fn a_refused_or_declined_prompt_records_nothing_and_says_why() {
    let mut m = model();
    m.record_now();
    assert!(m.on_launch(BrokerLaunch::cancelled("")).is_empty());
    let bar = m.notice().expect("a bar");
    assert_eq!(bar.title, text::NOT_RECORDED_TITLE);
    assert_eq!(bar.message, text::PROMPT_CANCELLED_MESSAGE);
    assert!(m.can_record());

    m.record_now();
    m.on_launch(BrokerLaunch::declined());
    assert_eq!(
        m.notice().map(|b| b.message.as_str()),
        Some(text::NOT_NOW_MESSAGE)
    );

    m.record_now();
    m.on_launch(BrokerLaunch::failed(
        "purge-broker.exe is not beside Purge.exe.",
    ));
    let bar = m.notice().expect("a bar");
    assert_eq!(bar.severity, Severity::Error);
    assert_eq!(bar.title, text::CANNOT_START_TITLE);
    assert_eq!(m.phase(), RecordsPhase::Idle);
}

#[test]
fn answers_out_of_turn_change_nothing() {
    let mut m = model();
    assert!(m.on_launch(BrokerLaunch::started()).is_empty());
    assert!(
        m.on_refreshed(Ok(RefreshResult {
            recorded: 1,
            unchanged: 0,
            failed: vec![],
            removed: 0,
            cancelled: false,
            warnings: Vec::new(),
        }))
        .is_empty()
    );
    assert!(
        m.on_state(Ok(FingerprintState {
            programs: 9,
            recorded: 9,
            last: None
        }))
        .is_empty()
    );
    assert_eq!(m.state_line(&clock()), text::NOT_COUNTED);
    assert!(m.notice().is_none());
}

#[test]
fn the_one_time_bar_shows_until_record_now() {
    let mut m = model();
    let bar = m.programs_bar().expect("the bar");
    assert_eq!(bar.message, text::PROGRAMS_BAR);
    assert_eq!(bar.action, Some(RecordsAction::RecordNow));
    assert!(bar.closable);
    assert_eq!(
        m.programs_bar_action(RecordsAction::RecordNow),
        vec![RecordsCall::Launch]
    );
    assert!(m.bar_seen());
    assert!(m.programs_bar().is_none());
    // Whatever the run does after, the bar stays gone.
    m.on_launch(BrokerLaunch::cancelled(""));
    assert!(m.programs_bar().is_none());
}

#[test]
fn the_one_time_bar_never_shows_again_after_its_close_or_the_cards_record_now() {
    let mut m = model();
    m.close_programs_bar();
    assert!(m.bar_seen() && m.programs_bar().is_none());

    let mut card = model();
    card.record_now();
    assert!(card.programs_bar().is_none());

    // The next run of the window reads it back from the settings.
    let next = RecordsModel::new(|_: &ProgramId| true, true);
    assert!(next.programs_bar().is_none());
}

#[test]
fn the_external_bar_is_for_a_scan_from_a_record_only() {
    let bar: InfoBar<()> = external_bar(Some(ScanMode::External)).expect("the bar");
    assert_eq!(bar.title, "Removed outside Purge.");
    assert!(bar.message.starts_with("This list comes from"));
    assert!(external_bar::<()>(Some(ScanMode::Post)).is_none());
    assert!(external_bar::<()>(Some(ScanMode::Forced)).is_none());
    assert!(external_bar::<()>(None).is_none());
    assert_eq!(
        leftovers_text::bar_external_text(Some("28 Nov")),
        "This list comes from Purge's record of 28 Nov."
    );
}
