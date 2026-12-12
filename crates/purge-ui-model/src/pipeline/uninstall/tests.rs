//! The port of `UninstallPageTests.cs` (the pipeline against a scripted broker, medium engine and
//! launcher) and the model part of `UninstallClientTests.cs` (the record step's phase lines).

use purge_model::{RunOutcome, ScanMode};
use purge_rpc::methods::{PrepareResult, Progress, RestorePoint, Route, RunResult, ScanResult};
use serde_json::json;

use super::*;
use crate::pipeline::rig::*;
use crate::pipeline::{CallError, LaunchResult, LaunchState, NoticeKind};

fn begin(rig: &mut Rig, c: &mut UninstallController) {
    let requests = c.begin(target());
    rig.pump(c, requests);
}

fn answer(rig: &mut Rig, c: &mut UninstallController, proceed: bool, restore: RestorePoint) {
    let requests = c.answer(UninstallAnswer::new(proceed, true, restore));
    rig.pump(c, requests);
}

fn single(c: &UninstallController) -> &UninstallNotice {
    assert_eq!(c.notices().len(), 1, "{:?}", c.notices());
    &c.notices()[0]
}

/// Begin, confirm with quiet and HighRisk, and run to the end.
fn run_through(rig: &mut Rig, c: &mut UninstallController) {
    begin(rig, c);
    rig.next_confirmation();
    answer(rig, c, true, RestorePoint::HighRisk);
}

fn fixture_error(stem: &str) -> CallError {
    CallError::Rpc(fixture(stem))
}

// ---- route selection --------------------------------------------------------------------------------

#[test]
fn a_broker_route_shows_the_brokers_command_and_runs_with_the_same_quiet_choice() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);
    let confirmation = rig.next_confirmation();

    assert_eq!(confirmation.command, QUIET);
    assert_eq!(confirmation.interactive_command, COMMAND);
    assert_eq!(confirmation.signer.as_deref(), Some("App Signer"));
    assert!(confirmation.quiet_available);
    assert!(
        confirmation
            .steps
            .iter()
            .any(|s| s.contains("as administrator"))
    );
    assert_eq!(rig.medium.route_calls, 0);
    assert_eq!(c.state_of(UninstallStep::Record), StepState::Done);
    assert_eq!(c.state_of(UninstallStep::Run), StepState::Pending);
    assert_eq!(c.state_of(UninstallStep::Ready), StepState::Pending);

    answer(&mut rig, &mut c, true, RestorePoint::HighRisk);

    assert_eq!(rig.broker.run_calls, 1);
    assert!(rig.broker.run_quiet);
    assert_eq!(rig.broker.command_for(rig.broker.run_quiet), QUIET);
    assert_eq!(rig.medium.run_calls, 0);
    let outcome = c.completed_outcome().expect("an outcome");
    assert_eq!(outcome.mode, ScanMode::Post);
    assert_eq!(outcome.restore_point, RestorePoint::HighRisk);
    assert_eq!(c.state_of(UninstallStep::CheckGone), StepState::Done);
    assert_eq!(c.state_of(UninstallStep::FindLeftovers), StepState::Done);
    assert_eq!(c.state_of(UninstallStep::Ready), StepState::Done);
    assert_eq!(rig.completed.len(), 1);
}

#[test]
fn a_medium_route_shows_the_engines_command_runs_it_and_then_the_broker_observes() {
    let local = r#""C:\Users\u\AppData\Local\App\unins000.exe""#;
    let interactive = format!("{local} /interactive");
    let quiet = format!("{local} /S");
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Medium, Some(QUIET))),
        Medium::with(route_of(Route::Medium, &interactive, Some(&quiet))),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);
    let confirmation = rig.next_confirmation();

    // The command shown is the medium engine's, because it is the process that runs it.
    assert_eq!(confirmation.command, quiet);
    assert_eq!(confirmation.interactive_command, interactive);
    assert_eq!(rig.medium.route_calls, 1);
    assert!(
        confirmation
            .steps
            .iter()
            .any(|s| s.contains("at your level"))
    );

    answer(&mut rig, &mut c, true, RestorePoint::Always);

    assert_eq!(rig.medium.run_calls, 1);
    assert!(rig.medium.run_quiet);
    assert_eq!(rig.medium.command_for(true), confirmation.command);
    assert_eq!(rig.broker.run_calls, 0);
    assert_eq!(rig.broker.observed_calls, 1);
    assert_eq!(rig.broker.observed_outcome, Some(RunOutcome::Success));
    assert!(
        rig.broker.observed_before_scan,
        "the order is prepare, run_user, observed"
    );
    assert_eq!(
        c.completed_outcome().map(|o| o.restore_point),
        Some(RestorePoint::Always)
    );
}

#[test]
fn a_quietless_program_offers_only_its_interactive_command() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Broker, None)),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);
    let confirmation = rig.next_confirmation();
    assert!(!confirmation.quiet_available);
    assert!(!confirmation.quiet);
    assert_eq!(confirmation.command, COMMAND);

    answer(&mut rig, &mut c, true, RestorePoint::HighRisk);
    assert!(
        !rig.broker.run_quiet,
        "a program with no quiet command runs interactively"
    );
}

// ---- a cancelled UAC --------------------------------------------------------------------------------

#[test]
fn a_cancelled_uac_changes_nothing_and_shows_the_cancelled_bar() {
    let mut rig = Rig::launching(
        LaunchResult::of(
            LaunchState::Cancelled,
            "You cancelled the Windows prompt. Nothing was changed.",
        ),
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);

    assert_eq!(rig.declined, Some(false)); // raised, and it was the Windows prompt
    assert_eq!(c.launch_state(), Some(LaunchState::Cancelled));
    let notice = single(&c);
    assert_eq!(notice.kind, NoticeKind::Info);
    // "Not now" at the explanation ends here too, so the words do not claim a cancelled Windows prompt.
    assert_eq!(notice.title, "Administrator permission was not given.");
    assert!(notice.can_retry);
    assert!(c.command().is_none());
    assert!(c.completed_outcome().is_none());
    assert!(!c.is_busy());
    assert_eq!(c.state_of(UninstallStep::Record), StepState::Pending);
}

#[test]
fn not_now_at_the_explanation_reaches_the_bar_as_declined() {
    let mut launch = LaunchResult::of(LaunchState::Cancelled, "");
    launch.declined_explanation = true;
    let mut rig = Rig::launching(
        launch,
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);

    assert_eq!(rig.declined, Some(true));
    assert_eq!(single(&c).title, "Administrator permission was not given.");
    assert!(single(&c).message.contains("you chose Not now"));
}

#[test]
fn a_standard_user_is_told_an_administrator_account_is_needed() {
    let mut rig = Rig::launching(
        LaunchResult::of(
            LaunchState::NotAdministrator,
            "Uninstalling needs an administrator account. Sign in with one, or ask its owner.",
        ),
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);

    let notice = single(&c);
    assert_eq!(notice.kind, NoticeKind::Error);
    assert!(
        notice
            .message
            .to_lowercase()
            .contains("administrator account")
    );
    // The title and the launcher's sentence are read together; the title does not say it a second time.
    assert!(
        !notice
            .title
            .to_lowercase()
            .contains("administrator account")
    );
    assert!(!notice.can_start_over);
    assert_eq!(c.state_of(UninstallStep::Record), StepState::Failed);
}

#[test]
fn a_broker_that_exits_before_its_pipe_shows_its_exit_code() {
    let mut launch = LaunchResult::of(
        LaunchState::CannotStart,
        "The administrator part could not start",
    );
    launch.exit_code = Some(5);
    let mut rig = Rig::launching(
        launch,
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);

    let notice = single(&c);
    assert_eq!(notice.kind, NoticeKind::Error);
    assert_eq!(notice.exit_code, Some(5));
    assert!(notice.can_start_over);
}

// ---- wrong route ------------------------------------------------------------------------------------

#[test]
fn a_medium_prepare_whose_engine_says_broker_is_a_wrong_route_refusal() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Medium, Some(QUIET))),
        Medium::with(route_of(Route::Broker, COMMAND, Some(QUIET))),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);

    assert!(rig.confirmations.is_empty());
    let notice = single(&c);
    assert_eq!(notice.kind, NoticeKind::Error);
    assert!(notice.title.to_lowercase().contains("wrong part"));
    assert_eq!(rig.medium.run_calls, 0);
    assert_eq!(rig.broker.run_calls, 0);
    assert!(c.completed_outcome().is_none());
    assert_eq!(c.state_of(UninstallStep::Record), StepState::Failed);
    assert_eq!(c.state_of(UninstallStep::Run), StepState::Pending);
}

#[test]
fn a_broker_run_refused_with_wrong_route_is_shown_as_that() {
    let mut broker = Broker::new(prepared_for(Route::Broker, Some(QUIET)));
    broker.run_error = Some(fixture_error("error.wrong_route"));
    let mut rig = Rig::new(broker, Medium::new());
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);

    let notice = single(&c);
    assert_eq!(notice.kind, NoticeKind::Error);
    assert!(notice.title.to_lowercase().contains("wrong part"));
    assert!(notice.message.contains("the user's level"));
    assert_eq!(c.state_of(UninstallStep::Run), StepState::Failed);
    assert!(c.completed_outcome().is_none());
}

// ---- the broker's own dialog ------------------------------------------------------------------------

#[test]
fn while_the_brokers_dialog_is_open_the_run_step_waits_and_says_nothing_has_run() {
    let mut broker = Broker::new(prepared_for(Route::Broker, Some(QUIET)));
    broker.hold_run = true;
    let mut rig = Rig::new(broker, Medium::new());
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);
    rig.next_confirmation();
    answer(&mut rig, &mut c, true, RestorePoint::Always);
    assert_eq!(rig.broker.run_calls, 1);

    assert_eq!(c.state_of(UninstallStep::Run), StepState::Active);
    let detail = c
        .detail_of(UninstallStep::Run)
        .unwrap_or_default()
        .to_owned();
    assert!(detail.contains("Waiting for the Purge security prompt"));
    assert!(detail.contains("Nothing has run yet"));
    assert_eq!(rig.broker.run_restore_point, Some(RestorePoint::Always));
    assert!(c.awaiting_prompt());

    c.on_consent_shown("A1B2-C3D4");
    let detail = c.detail_of(UninstallStep::Run).unwrap_or_default();
    assert!(detail.contains("A1B2-C3D4"));
    assert!(detail.contains("Nothing has run yet"));
    assert!(c.completed_outcome().is_none());
    assert!(c.awaiting_prompt(), "the prompt is up: nothing runs yet");

    // The broker's first report means the prompt was approved and the uninstaller started.
    c.on_progress(&Progress {
        request: purge_rpc::frame::RequestId(1),
        program_id: None,
        phase: "Running its uninstaller".into(),
        done: 0,
        total: None,
        grace_wait_secs: None,
    });
    assert!(!c.awaiting_prompt(), "the uninstaller runs once it reports");

    rig.release_run(&mut c);
    assert_eq!(c.state_of(UninstallStep::Run), StepState::Done);
    assert!(c.completed_outcome().is_some());
}

#[test]
fn a_declined_broker_dialog_runs_nothing_and_retry_asks_again() {
    let mut broker = Broker::new(prepared_for(Route::Broker, Some(QUIET)));
    broker.first_run_error = Some(fixture_error("error.consent_declined"));
    let mut rig = Rig::new(broker, Medium::new());
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);

    let notice = single(&c);
    assert_eq!(notice.kind, NoticeKind::Info);
    assert!(notice.title.to_lowercase().contains("declined"));
    assert!(notice.message.contains("Nothing was run"));
    assert!(notice.can_retry);
    assert!(
        !notice.can_force,
        "nothing ran, so there is nothing to force"
    );
    assert_eq!(c.state_of(UninstallStep::Run), StepState::Warning);
    assert_eq!(rig.broker.observed_calls, 0);
    assert_eq!(rig.broker.scan_calls, 0);
    assert!(c.completed_outcome().is_none());

    let requests = c.retry();
    rig.pump(&mut c, requests);
    assert_eq!(rig.broker.run_calls, 2);
    assert!(c.completed_outcome().is_some());
}

// ---- a failed uninstaller, with forced offered ------------------------------------------------------

#[test]
fn a_failed_broker_uninstaller_offers_the_forced_cleanup_and_scans_forced() {
    let mut broker = Broker::new(prepared_for(Route::Broker, Some(QUIET)));
    broker.run_error = Some(fixture_error("error.uninstall_failed"));
    let mut rig = Rig::new(broker, Medium::new());
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);

    let notice = single(&c);
    assert_eq!(notice.kind, NoticeKind::Error);
    assert_eq!(notice.exit_code, Some(1603));
    assert!(notice.can_force, "forced_offered from error.data");
    assert!(notice.can_retry);
    assert!(
        notice
            .message
            .starts_with("The uninstaller ended with exit code 1603. ")
    );
    assert_eq!(c.state_of(UninstallStep::Run), StepState::Failed);
    assert_eq!(rig.broker.scan_calls, 0);

    let requests = c.force();
    rig.pump(&mut c, requests);
    let outcome = rig.completed.last().expect("the forced scan");

    assert!(rig.broker.scan_forced);
    assert_eq!(rig.broker.scan_calls, 1);
    assert_eq!(outcome.mode, ScanMode::Forced);
    assert!(!c.notices().iter().any(|n| n.kind == NoticeKind::Error));
    assert_eq!(c.state_of(UninstallStep::CheckGone), StepState::Warning);
    assert_eq!(
        c.detail_of(UninstallStep::CheckGone),
        Some("Not checked: the uninstaller failed")
    );
}

#[test]
fn a_failed_medium_uninstaller_observes_then_offers_the_forced_cleanup() {
    let mut medium = Medium::new();
    medium.run = run_user(1603, "Failed");
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Medium, Some(QUIET))),
        medium,
    );
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);

    assert_eq!(rig.broker.observed_calls, 1);
    assert_eq!(rig.broker.observed_outcome, Some(RunOutcome::Failed));
    let notice = single(&c);
    assert_eq!(notice.kind, NoticeKind::Error);
    assert_eq!(notice.exit_code, Some(1603));
    assert!(notice.can_force);

    let requests = c.force();
    rig.pump(&mut c, requests);
    let outcome = rig.completed.last().expect("the forced scan");
    assert!(rig.broker.scan_forced);
    assert_eq!(outcome.mode, ScanMode::Forced);
    assert_eq!(rig.broker.observed_calls, 1);
}

// ---- a stage that runs again clears the scan from before --------------------------------------------

#[test]
fn check_again_after_a_completed_scan_leaves_no_outcome_until_the_new_scan_is_in() {
    // The Uninstall page may hold the completed scan for the Leftovers page; while the pipeline runs again
    // it must not hand that scan over with the broker this run is using.
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);
    let first = c.completed_outcome().cloned().expect("an outcome");

    let requests = c.recheck();
    rig.pump(&mut c, requests);
    rig.next_confirmation();

    assert!(c.is_busy());
    assert!(c.completed_outcome().is_none());
    assert!(c.has_broker());
    assert_eq!(rig.broker.closed, 0);

    answer(&mut rig, &mut c, true, RestorePoint::HighRisk);

    let second = c.completed_outcome().expect("a new outcome");
    assert_ne!(&first, second);
    assert_eq!(rig.broker.scan_calls, 2);
}

#[test]
fn a_forced_cleanup_after_a_completed_scan_clears_the_old_outcome_before_it_scans() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);
    let first = c.completed_outcome().cloned().expect("an outcome");

    let requests = c.force();
    assert!(
        c.is_busy() && c.completed_outcome().is_none(),
        "the scan from before stayed while the forced scan ran"
    );
    rig.pump(&mut c, requests);

    let second = c.completed_outcome().expect("a new outcome");
    assert_ne!(&first, second);
    assert!(second.forced());
}

// ---- the Programs page learns what the run did ------------------------------------------------------

#[test]
fn the_run_tells_the_page_once_whether_purge_removed_the_program() {
    for (how, removed) in [
        ("broker-gone", true),
        ("broker-still-installed", false),
        ("medium-gone", true),
        ("medium-failed", false),
    ] {
        let route = if how.starts_with("medium") {
            Route::Medium
        } else {
            Route::Broker
        };
        let mut broker = Broker::new(prepared_for(route, Some(QUIET)));
        if how == "broker-still-installed" {
            broker.run = run_result(0, "Success", false, false);
        }
        let mut medium = Medium::with(route_of(route, COMMAND, Some(QUIET)));
        if how == "medium-failed" {
            medium.run = run_user(1603, "Failed");
        }
        let mut rig = Rig::new(broker, medium);
        let mut c = UninstallController::new();
        run_through(&mut rig, &mut c);

        assert_eq!(rig.ended, vec![(target(), removed)], "{how}");
    }
}

#[test]
fn a_declined_prompt_runs_nothing_and_tells_the_page_nothing() {
    let mut broker = Broker::new(prepared_for(Route::Broker, Some(QUIET)));
    broker.run_error = Some(rpc_error(json!({ "kind": "consent_declined" })));
    let mut rig = Rig::new(broker, Medium::new());
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);

    assert!(rig.ended.is_empty());
}

// ---- still installed and restart ----------------------------------------------------------------------

#[test]
fn a_still_installed_program_scans_forced_and_says_so() {
    let mut broker = Broker::new(prepared_for(Route::Broker, Some(QUIET)));
    broker.run = run_result(0, "Success", false, true);
    let mut rig = Rig::new(broker, Medium::new());
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);

    assert!(rig.broker.scan_forced);
    assert_eq!(c.state_of(UninstallStep::CheckGone), StepState::Warning);
    assert!(c.notices().iter().any(
        |n| n.kind == NoticeKind::Warning && n.title.to_lowercase().contains("still installed")
    ));
    assert!(c.completed_outcome().is_some_and(UninstallOutcome::forced));
}

#[test]
fn a_restart_request_is_text_only() {
    let mut broker = Broker::new(prepared_for(Route::Broker, Some(QUIET)));
    broker.run = run_result(3010, "SuccessReboot", true, true);
    let mut rig = Rig::new(broker, Medium::new());
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);

    assert!(
        c.notices()
            .iter()
            .any(|n| n.kind == NoticeKind::Info && n.title.to_lowercase().contains("restart"))
    );
    assert!(c.completed_outcome().is_some());
}

// ---- links that die mid-run -------------------------------------------------------------------------

#[test]
fn a_broker_that_dies_mid_run_keeps_the_page_and_offers_a_start_over() {
    let mut broker = Broker::new(prepared_for(Route::Broker, Some(QUIET)));
    broker.run_error = Some(CallError::link("The administrator part ended.", false));
    let mut rig = Rig::new(broker, Medium::new());
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);

    let notice = single(&c);
    assert_eq!(notice.kind, NoticeKind::Error);
    assert!(
        notice
            .title
            .to_lowercase()
            .contains("administrator part ended")
    );
    assert!(notice.can_start_over);
    assert_eq!(c.state_of(UninstallStep::Run), StepState::Failed);

    // Start over closes the dead link and starts a fresh broker: the UAC prompt appears again.
    let requests = c.start_over();
    rig.pump(&mut c, requests);
    rig.next_confirmation();
    answer(&mut rig, &mut c, false, RestorePoint::HighRisk);

    assert_eq!(rig.launches, 2);
    assert_eq!(rig.broker.closed, 1);
    assert!(
        c.notices()
            .iter()
            .any(|n| n.kind == NoticeKind::Info && n.title.to_lowercase().contains("cancelled"))
    );
}

#[test]
fn an_engine_that_dies_mid_run_asks_for_a_restart_of_purge() {
    let mut medium = Medium::new();
    medium.run_error = Some(CallError::link("The engine ended (exit code 3).", false));
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Medium, Some(QUIET))),
        medium,
    );
    // Watching off: a run with no watch attempt needs no observation.
    let mut c = UninstallController::new();
    c.set_start_values(StartValues {
        watch: Some(false),
        ..StartValues::default()
    });
    run_through(&mut rig, &mut c);

    let notice = single(&c);
    assert_eq!(notice.kind, NoticeKind::Error);
    assert!(notice.title.to_lowercase().contains("engine ended"));
    assert!(notice.can_start_over);
    assert_eq!(rig.broker.observed_calls, 0);
}

// UI-LEVEL: the engine's level rule refused the run. The bar says it in Purge's words, with "Restart
// normally" where a restart helps, never the engine's message (its SIDs) and never "Start over".
#[test]
fn an_engine_level_refusal_is_the_level_bar_never_the_raw_text() {
    use purge_rpc::error::{ErrorObject, LevelRefusal};

    let raw = "start Purge normally: the engine runs as S-1-5-21-1-2-3-1001 (elevated) but the                shell as S-1-5-21-1-2-3-1001 (medium); Purge runs a medium-route uninstaller only                at the user's level";
    for (refusal, restart, words) in [
        (LevelRefusal::AboveShell, true, "started as administrator"),
        (LevelRefusal::OtherUser, false, "another account"),
        (
            LevelRefusal::NoShell,
            false,
            "cannot find the Windows desktop",
        ),
        (
            LevelRefusal::BelowShell,
            false,
            "desktop runs as administrator",
        ),
    ] {
        let mut medium = Medium::new();
        medium.run_error = Some(CallError::Rpc(ErrorObject::level_refused(raw, refusal)));
        let mut rig = Rig::new(
            Broker::new(prepared_for(Route::Medium, Some(QUIET))),
            medium,
        );
        let mut c = UninstallController::new();
        c.set_start_values(StartValues {
            watch: Some(false),
            ..StartValues::default()
        });
        run_through(&mut rig, &mut c);

        let notice = single(&c);
        assert_eq!(notice.kind, NoticeKind::Error, "{refusal:?}");
        assert_eq!(notice.title, "The uninstaller was not run.");
        assert!(
            notice.message.contains(words),
            "{refusal:?}: {}",
            notice.message
        );
        assert!(!notice.message.contains("S-1-"), "{}", notice.message);
        assert!(!notice.message.contains("runtime"), "{}", notice.message);
        assert_eq!(notice.can_restart_normally, restart, "{refusal:?}");
        assert!(!notice.can_start_over, "{refusal:?}");
        assert!(!notice.can_retry && !notice.can_force, "{refusal:?}");
        assert_eq!(c.state_of(UninstallStep::Run), StepState::Failed);
        assert_eq!(rig.broker.observed_calls, 0);
    }

    // The fixture of the wire says the same.
    let mut medium = Medium::new();
    medium.run_error = Some(fixture_error("error.runtime.level"));
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Medium, Some(QUIET))),
        medium,
    );
    let mut c = UninstallController::new();
    c.set_start_values(StartValues {
        watch: Some(false),
        ..StartValues::default()
    });
    run_through(&mut rig, &mut c);
    assert_eq!(single(&c).message, crate::level::text::ELEVATED);
    assert!(single(&c).can_restart_normally);

    // A runtime error without a level is shown as before.
    let mut medium = Medium::new();
    medium.run_error = Some(fixture_error("error.runtime"));
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Medium, Some(QUIET))),
        medium,
    );
    let mut c = UninstallController::new();
    c.set_start_values(StartValues {
        watch: Some(false),
        ..StartValues::default()
    });
    run_through(&mut rig, &mut c);
    assert!(!single(&c).can_restart_normally);
    assert!(single(&c).can_start_over);
}

// ---- beyond the C# tests: answers out of turn, the guard, the fixtures ------------------------------

#[test]
fn an_answer_the_pipeline_is_not_waiting_for_is_ignored_and_a_second_begin_while_busy_too() {
    let mut c = UninstallController::new();
    assert!(
        c.on_scan(Ok(fixture("pipe.leftovers.scan.result")))
            .is_empty()
    );
    assert!(c.completed_outcome().is_none());

    let requests = c.begin(target());
    assert_eq!(requests, vec![PipelineRequest::Launch]);
    assert!(c.is_busy());
    assert!(c.begin(target()).is_empty(), "a second begin is ignored");
    assert!(
        c.on_prepare(Ok(PrepareResult {
            programs: vec![],
            timings: None,
        }))
        .is_empty(),
        "the launch is awaited, not the prepare"
    );
    assert_eq!(c.state_of(UninstallStep::Record), StepState::Active);
    assert_eq!(
        c.detail_of(UninstallStep::Record),
        Some("Starting the administrator part")
    );
}

#[test]
fn the_wire_fixtures_carry_a_broker_run_to_the_end() {
    let mut c = UninstallController::new();
    c.begin(UninstallTarget::new(id("HKLM|64|Git_is1"), "Git"));
    c.on_launch(LaunchResult::started());
    let confirm = c.on_prepare(Ok(fixture("pipe.uninstall.prepare.result")));
    let [PipelineRequest::Confirm(confirmation)] = confirm.as_slice() else {
        panic!("a confirmation: {confirm:?}");
    };
    assert_eq!(
        confirmation.command,
        r#""C:\Program Files\Git\unins000.exe" /SILENT"#
    );
    assert_eq!(confirmation.signer.as_deref(), Some("Johannes Schindelin"));
    assert_eq!(c.route_text(), Some("Administrator"));

    let run = c.answer(UninstallAnswer::new(true, true, RestorePoint::HighRisk));
    assert!(matches!(
        run.as_slice(),
        [PipelineRequest::Run { quiet: true, .. }]
    ));
    let after: RunResult = fixture("pipe.uninstall.run.result");
    let scan = c.on_run(Ok(after));
    assert!(matches!(
        scan.as_slice(),
        [
            PipelineRequest::RunEnded { removed: true, .. },
            PipelineRequest::Scan { forced: false, .. }
        ]
    ));
    assert_eq!(
        c.detail_of(UninstallStep::Run),
        Some("Finished, exit code 0 · quiet mode")
    );
    let result: ScanResult = fixture("pipe.leftovers.scan.result");
    let done = c.on_scan(Ok(result));
    assert!(matches!(done.as_slice(), [PipelineRequest::Completed(_)]));
    assert_eq!(
        c.detail_of(UninstallStep::FindLeftovers),
        Some("29 leftovers (post) · 20 pre-selected")
    );
    assert_eq!(c.current_step(), UninstallStep::Ready);
    assert!(!c.is_busy());
}

#[test]
fn the_medium_fixtures_show_the_running_process_and_observe_a_partial_removal() {
    let mut c = UninstallController::new();
    c.set_start_values(StartValues {
        watch: Some(true),
        ..StartValues::default()
    });
    c.begin(UninstallTarget::new(
        id("HKU:S-1-5-21-1-2-3-1001|64|VSCode"),
        "VS Code",
    ));
    c.on_launch(LaunchResult::started());
    let mut prepared = prepared_for(Route::Medium, Some(QUIET));
    prepared.program_id = id("HKU:S-1-5-21-1-2-3-1001|64|VSCode");
    let route = c.on_prepare(Ok(PrepareResult {
        programs: vec![prepared],
        timings: None,
    }));
    assert!(matches!(route.as_slice(), [PipelineRequest::Route { .. }]));
    let confirm = c.on_route(Ok(fixture("stdio.uninstall.route.result")));
    let [PipelineRequest::Confirm(confirmation)] = confirm.as_slice() else {
        panic!("a confirmation: {confirm:?}");
    };
    assert_eq!(confirmation.running.len(), 1);
    assert_eq!(confirmation.running[0].name, "Code.exe");
    assert_eq!(c.route_text(), Some("This user's level"));

    // M5: the opted-in watch starts before the uninstaller.
    let watch = c.answer(UninstallAnswer::new(true, false, RestorePoint::Off));
    assert!(matches!(watch[..], [PipelineRequest::Watch { .. }]));
    let run = c.on_watch(Ok(fixture("pipe.uninstall.watch.result")));
    assert!(matches!(run[..], [PipelineRequest::RunUser { .. }]));
    let observed = c.on_run_user(Ok(fixture("stdio.uninstall.run_user.result")));
    assert!(matches!(
        observed.as_slice(),
        [PipelineRequest::Observed {
            outcome: Some(RunOutcome::Success),
            ..
        }]
    ));
    let scan = c.on_observed(Ok(fixture("pipe.uninstall.observed.result")));
    assert!(matches!(
        scan.as_slice(),
        [
            PipelineRequest::RunEnded { removed: false, .. },
            PipelineRequest::Scan { forced: true, .. }
        ]
    ));
    assert_eq!(c.state_of(UninstallStep::CheckGone), StepState::Warning);
}

#[test]
fn not_now_at_the_confirm_dialog_records_only_and_keeps_the_broker() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);
    rig.next_confirmation();
    answer(&mut rig, &mut c, false, RestorePoint::HighRisk);

    let notice = single(&c);
    assert_eq!(notice.title, "Uninstall cancelled.");
    assert_eq!(
        notice.message,
        "Nothing was changed. The program was only recorded."
    );
    assert!(!c.is_busy());
    assert!(c.has_broker());
    assert_eq!(rig.broker.run_calls, 0);

    // The page goes away: the broker ends with it, unless it was handed over.
    assert_eq!(c.close(), vec![PipelineRequest::CloseBroker]);
}

#[test]
fn a_broker_handed_over_is_not_closed_with_the_page() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);
    assert!(c.take_broker());
    assert!(!c.take_broker());
    assert!(c.close().is_empty());
}

#[test]
fn the_declined_bars_try_again_goes_once_the_run_restarts() {
    let mut broker = Broker::new(prepared_for(Route::Broker, Some(QUIET)));
    broker.first_run_error = Some(fixture_error("error.consent_declined"));
    let mut rig = Rig::new(broker, Medium::new());
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);
    assert!(single(&c).can_retry);

    let requests = c.retry();
    assert!(c.is_busy());
    assert!(
        c.notices().iter().all(|n| !n.can_retry),
        "the run under way answered the Try again: {:?}",
        c.notices()
    );
    rig.pump(&mut c, requests);
}

#[test]
fn an_ended_session_of_an_idle_run_says_so_and_is_not_closed_again() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);
    rig.next_confirmation();
    answer(&mut rig, &mut c, false, RestorePoint::HighRisk);
    assert!(c.has_broker());

    c.on_broker_ended();
    assert!(!c.has_broker());
    let ended = c
        .notices()
        .iter()
        .find(|n| n.title == strings::BROKER_ENDED_TITLE)
        .expect("the ended bar");
    assert!(ended.can_start_over);
    assert!(c.close().is_empty(), "nothing left to close");
}

#[test]
fn a_medium_run_never_starts_without_the_broker_that_observes_it() {
    let local = r#""C:\Users\u\AppData\Local\App\unins000.exe""#;
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Medium, Some(QUIET))),
        Medium::with(route_of(Route::Medium, local, None)),
    );
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);
    rig.next_confirmation();
    // The session ended while the confirmation was open (another page took it).
    c.on_broker_ended();
    answer(&mut rig, &mut c, true, RestorePoint::HighRisk);

    assert_eq!(rig.medium.run_calls, 0, "nothing ran");
    assert!(!c.is_busy());
    assert_eq!(c.state_of(UninstallStep::Run), StepState::Failed);
    assert!(
        c.notices()
            .iter()
            .any(|n| n.title == strings::BROKER_ENDED_TITLE && n.can_start_over)
    );
}

#[test]
fn run_user_refused_by_the_window_fails_as_the_broker_ending() {
    let local = r#""C:\Users\u\AppData\Local\App\unins000.exe""#;
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Medium, Some(QUIET))),
        Medium::with(route_of(Route::Medium, local, None)),
    );
    let mut c = UninstallController::new();
    c.set_start_values(StartValues {
        watch: Some(true),
        ..StartValues::default()
    });
    begin(&mut rig, &mut c);
    rig.next_confirmation();
    // Answered without the rig: the RunUser request is the window's to refuse.
    let watch = c.answer(UninstallAnswer::new(true, false, RestorePoint::HighRisk));
    assert!(matches!(watch[..], [PipelineRequest::Watch { .. }]));
    let requests = c.on_watch(Ok(fixture("pipe.uninstall.watch.result")));
    assert!(matches!(requests[..], [PipelineRequest::RunUser { .. }]));
    assert!(c.on_run_user_without_broker().is_empty());
    assert!(c.watch().text().is_none());
    assert!(!c.is_busy());
    assert!(
        c.notices()
            .iter()
            .any(|n| n.title == strings::BROKER_ENDED_TITLE)
    );
}

#[test]
fn progress_lines_go_to_the_step_that_waits() {
    let mut c = UninstallController::new();
    c.begin(target());
    c.on_launch(LaunchResult::started());
    c.on_progress(&wire(
        json!({ "request": 5, "phase": "harvest: reading roots, Inno log", "done": 0, "total": 0 }),
    ));
    assert_eq!(
        c.detail_of(UninstallStep::Record),
        Some(
            "Taking a snapshot of this PC to compare with after the uninstall. This usually takes 10 to 20 seconds."
        )
    );
}

#[test]
fn record_phases_read_plainly() {
    for (phase, text) in [
        (None, "Recording what the program registered"),
        (
            Some("harvest: reading the inventory"),
            "Finding the program",
        ),
        (
            Some("harvest: 586 entries; target HKLM|64|Git_is1 (Git) (173 ms)"),
            "Finding the program",
        ),
        (
            Some("loading the baseline Professional-26300.9974"),
            "Loading what a clean Windows looks like",
        ),
        (
            Some("baseline view local-Professional-26300.9974+2 loaded: trust merged (171 ms)"),
            "Loading what a clean Windows looks like",
        ),
        (
            Some("harvest: reading roots, Inno log, anchors and the reference snapshot"),
            "Taking a snapshot of this PC to compare with after the uninstall. This usually takes 10 to 20 seconds.",
        ),
        (
            Some(
                "harvest: 1 roots, 10 exes, 0 Inno records, 40 reference-snapshot entries (8739 ms)",
            ),
            "Recording what the program registered",
        ),
        (
            Some("something new"),
            "Recording what the program registered",
        ),
    ] {
        assert_eq!(record_phase_text(phase), text, "{phase:?}");
    }
}

// ---- M4-SETTINGS: where a run's choices start (docs/M4_PLAN.md F7) ----------------------------------

fn with_start(start: StartValues) -> UninstallController {
    let mut c = UninstallController::new();
    c.set_start_values(start);
    c
}

fn broker_rig() -> Rig {
    Rig::new(
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    )
}

fn asking() -> StartValues {
    StartValues {
        after_uninstall: AfterUninstall::Ask,
        ..StartValues::default()
    }
}

#[test]
fn the_start_values_reach_the_confirm_dialog_and_the_next_run_starts_from_them_again() {
    let start = StartValues {
        quiet: false,
        restore_point: RestorePoint::Always,
        after_uninstall: AfterUninstall::Scan,
        watch: Some(true),
    };
    let mut rig = broker_rig();
    let mut c = with_start(start);
    assert_eq!(c.restore_point(), RestorePoint::Always, "before any run");
    begin(&mut rig, &mut c);
    let confirmation = rig.next_confirmation();
    assert!(confirmation.quiet_available && !confirmation.quiet);
    assert_eq!(confirmation.command, COMMAND);
    assert_eq!(confirmation.restore_point, RestorePoint::Always);

    // This run's own answer wins, all the way to the Leftovers page.
    answer(&mut rig, &mut c, true, RestorePoint::Off);
    assert!(rig.broker.run_quiet);
    assert_eq!(rig.broker.run_restore_point, Some(RestorePoint::Off));
    let outcome = c.completed_outcome().expect("an outcome");
    assert_eq!(outcome.restore_point, RestorePoint::Off);

    // The next run starts from the setting again.
    begin(&mut rig, &mut c);
    let confirmation = rig.next_confirmation();
    assert!(!confirmation.quiet);
    assert_eq!(confirmation.restore_point, RestorePoint::Always);
}

#[test]
fn a_change_of_the_setting_leaves_the_run_on_the_page_as_it_is() {
    let mut rig = broker_rig();
    let mut c = UninstallController::new();
    begin(&mut rig, &mut c);
    rig.next_confirmation();
    c.set_start_values(StartValues {
        restore_point: RestorePoint::Off,
        ..StartValues::default()
    });
    assert_eq!(c.restore_point(), RestorePoint::HighRisk);
}

#[test]
fn ask_sends_no_scan_until_the_user_asks() {
    let mut rig = broker_rig();
    let mut c = with_start(asking());
    run_through(&mut rig, &mut c);

    assert_eq!(rig.broker.run_calls, 1);
    assert_eq!(rig.broker.scan_calls, 0, "nothing scans by itself");
    assert!(c.is_asking() && !c.is_busy() && c.completed_outcome().is_none());
    assert!(c.has_broker(), "the session waits");
    assert_eq!(c.state_of(UninstallStep::Run), StepState::Done);
    assert_eq!(c.state_of(UninstallStep::CheckGone), StepState::Done);
    assert_eq!(c.state_of(UninstallStep::FindLeftovers), StepState::Pending);
    assert!(single(&c).can_find);
    assert_eq!(rig.ended.len(), 1, "the program left the list as ever");
    // Nothing else that would re-read the program starts.
    assert!(c.recheck().is_empty() && c.is_asking());

    let requests = c.find();
    assert!(
        matches!(
            requests.as_slice(),
            [PipelineRequest::Scan { forced: false, .. }]
        ),
        "{requests:?}"
    );
    rig.pump(&mut c, requests);
    assert_eq!(rig.broker.scan_calls, 1);
    assert!(!c.is_asking());
    assert!(c.notices().is_empty(), "{:?}", c.notices());
    assert_eq!(c.completed_outcome().map(|o| o.mode), Some(ScanMode::Post));
    assert!(c.find().is_empty(), "once");
}

#[test]
fn ask_keeps_the_forced_mode_on_the_medium_route() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Medium, Some(QUIET))),
        Medium::with(route_of(Route::Medium, COMMAND, Some(QUIET))),
    );
    let mut c = with_start(asking());
    run_through(&mut rig, &mut c);
    assert_eq!(rig.broker.observed_calls, 1);
    assert_eq!(rig.broker.scan_calls, 0);
    assert!(c.is_asking());
    let requests = c.find();
    rig.pump(&mut c, requests);
    assert_eq!(rig.broker.scan_calls, 1);
    assert!(!rig.broker.scan_forced);
}

#[test]
fn ask_with_parts_left_scans_forced_when_asked() {
    let mut rig = broker_rig();
    rig.broker.run = run_result(0, "Success", false, false);
    let mut c = with_start(asking());
    run_through(&mut rig, &mut c);
    assert_eq!(rig.broker.scan_calls, 0);
    let requests = c.find();
    rig.pump(&mut c, requests);
    assert!(rig.broker.scan_forced);
}

#[test]
fn a_session_that_ends_while_the_scan_waits_says_so_and_offers_no_second_uninstall() {
    let mut rig = broker_rig();
    let mut c = with_start(asking());
    run_through(&mut rig, &mut c);
    c.on_broker_ended();
    assert!(!c.is_asking() && c.find().is_empty());
    let notice = single(&c);
    assert!(!notice.can_find && !notice.can_start_over && !notice.can_retry);
    assert_eq!(notice.message, strings::ENDED_BEFORE_LEFTOVERS);
    assert_eq!(rig.broker.scan_calls, 0);
}

/// Where a run has no restore-point box, the setting only ever adds one.
#[test]
fn without_a_box_the_setting_adds_a_restore_point_and_never_takes_one_away() {
    for (set, without) in [
        (RestorePoint::Off, RestorePoint::HighRisk),
        (RestorePoint::HighRisk, RestorePoint::HighRisk),
        (RestorePoint::Always, RestorePoint::Always),
    ] {
        let start = StartValues {
            restore_point: set,
            ..StartValues::default()
        };
        assert_eq!(start.restore_point_without_box(), without);
        let mut page = crate::pipeline::UninstallPage::new();
        page.set_start_values(start);
        assert_eq!(page.force_controller().restore_point(), without);
    }
}

// ---- M5-UI: the watch -------------------------------------------------------------------------------

mod watch {
    use purge_model::{TraceReason, TraceState, TraceSummary};
    use purge_rpc::methods::Progress;

    use super::*;
    use crate::pipeline::WatchStatus;
    use crate::pipeline::watch::{WATCHING, incomplete_bar};

    fn summary(state: TraceState, lost: u64, processes: u32, changes: u64) -> TraceSummary {
        TraceSummary {
            state,
            reason: None,
            lost,
            processes,
            changes,
            foreign_children: 0,
        }
    }

    fn with_watch(watch: Option<bool>) -> UninstallController {
        let mut c = UninstallController::new();
        c.set_start_values(StartValues {
            watch,
            ..StartValues::default()
        });
        c
    }

    fn medium_rig() -> Rig {
        Rig::new(
            Broker::new(prepared_for(Route::Medium, Some(QUIET))),
            Medium::new(),
        )
    }

    fn text(c: &UninstallController) -> Option<String> {
        c.watch().text()
    }

    #[test]
    fn a_broker_run_is_watched_while_it_runs_and_then_says_the_brokers_summary() {
        let mut rig = Rig::new(
            Broker::new(prepared_for(Route::Broker, Some(QUIET))),
            Medium::new(),
        );
        rig.broker.hold_run = true;
        let watched = summary(TraceState::Watched, 0, 3, 214);
        rig.broker.run.trace = Some(watched);
        let mut c = with_watch(Some(true));
        run_through(&mut rig, &mut c);

        assert_eq!(
            rig.broker.run_watch,
            Some(true),
            "uninstall.run asks for the watch"
        );
        assert_eq!(c.watch(), WatchStatus::Watching);
        assert_eq!(text(&c).as_deref(), Some(WATCHING));
        // The broker's "watching" phase is the watch line's, not the step's.
        let before = c.detail_of(UninstallStep::Run).map(str::to_owned);
        let watching: Progress =
            wire(json!({"request": 3, "phase": Progress::PHASE_WATCHING, "done": 0}));
        c.on_progress(&watching);
        assert_eq!(c.detail_of(UninstallStep::Run).map(str::to_owned), before);

        rig.release_run(&mut c);
        assert_eq!(c.watch(), WatchStatus::Reported(watched));
        assert_eq!(
            text(&c).as_deref(),
            Some("Watched: 214 changes by 3 processes")
        );
        assert_eq!(rig.completed[0].trace, Some(watched));
        assert!(incomplete_bar::<()>(rig.completed[0].trace.as_ref()).is_none());
        assert_eq!(
            rig.broker.watch_calls, 0,
            "the broker route needs no uninstall.watch"
        );
    }

    #[test]
    fn the_medium_route_starts_the_watch_before_the_uninstaller_and_the_observation_ends_it() {
        let mut rig = medium_rig();
        let watched = summary(TraceState::Watched, 0, 2, 46);
        rig.broker.observed_trace = Some(watched);
        let mut c = with_watch(Some(true));
        run_through(&mut rig, &mut c);

        assert_eq!(rig.broker.watch_calls, 1);
        assert!(rig.broker.watch_before_run_user, "watch, then run_user");
        assert_eq!(rig.medium.run_calls, 1);
        assert_eq!(rig.broker.observed_calls, 1);
        assert_eq!(
            text(&c).as_deref(),
            Some("Watched: 46 changes by 2 processes")
        );
        assert_eq!(c.completed_outcome().and_then(|o| o.trace), Some(watched));
    }

    /// T1: a watch that is refused or fails changes nothing about the run; only its line says so.
    #[test]
    fn a_refused_or_failed_watch_never_stops_the_run() {
        let refused = || -> Result<WatchResult, CallError> {
            Ok(wire(
                json!({"state": "not_watched", "reason": "too_many_sessions"}),
            ))
        };
        let failed = || -> Result<WatchResult, CallError> {
            Err(rpc_error(
                json!({"kind": "runtime", "message": "uninstall.watch is not implemented in this build"}),
            ))
        };
        for (answer, line) in [
            (
                refused(),
                "Not watched: Windows has no room for another watch",
            ),
            (failed(), "Not watched: the watch stopped with an error"),
        ] {
            let mut rig = medium_rig();
            rig.broker.watch = answer;
            let mut c = with_watch(Some(true));
            run_through(&mut rig, &mut c);
            assert_eq!(rig.medium.run_calls, 1, "{line}");
            assert_eq!(rig.broker.observed_calls, 1, "{line}");
            assert_eq!(c.state_of(UninstallStep::Run), StepState::Done, "{line}");
            assert!(c.completed_outcome().is_some(), "{line}");
            assert!(c.notices().is_empty(), "{line}: {:?}", c.notices());
            assert_eq!(text(&c).as_deref(), Some(line));
            // The Leftovers page warns that the list may be missing what was not watched.
            let trace = c.completed_outcome().and_then(|o| o.trace);
            assert!(incomplete_bar::<()>(trace.as_ref()).is_some(), "{line}");
        }
        // A link that ended stops the run as uninstall.run_user would: the broker's observation
        // afterwards needs it.
        let mut rig = medium_rig();
        rig.broker.watch = Err(CallError::link("pipe closed", false));
        let mut c = with_watch(Some(true));
        run_through(&mut rig, &mut c);
        assert_eq!(rig.medium.run_calls, 0);
        assert_eq!(text(&c), None);
    }

    #[test]
    fn run_user_errors_end_the_watch_and_keep_the_engine_error() {
        let errors = [
            (
                fixture_error("error.wrong_route"),
                strings::WRONG_PART_TITLE,
            ),
            (
                rpc_error(json!({"kind":"runtime", "message":"could not run"})),
                strings::ENGINE_REFUSED_TITLE,
            ),
            (
                CallError::link("engine closed", false),
                strings::ENGINE_ENDED_TITLE,
            ),
            (CallError::Cancelled, strings::STOPPED_TITLE),
        ];
        for (error, title) in errors {
            for response_lost in [false, true] {
                let mut rig = medium_rig();
                if response_lost {
                    rig.broker.watch =
                        Err(CallError::Other("watch reply could not be decoded".into()));
                }
                rig.medium.run_error = Some(error.clone());
                let mut c = with_watch(Some(true));
                run_through(&mut rig, &mut c);

                assert_eq!(rig.broker.watch_calls, 1);
                assert_eq!(rig.broker.observed_calls, 1);
                assert_eq!(rig.broker.observed_outcome, Some(RunOutcome::Failed));
                assert_eq!(rig.broker.scan_calls, 0);
                assert_eq!(single(&c).title, title);
                assert!(c.completed_outcome().is_none());
                assert!(!c.is_busy());
            }
        }
    }

    #[test]
    fn without_a_watch_attempt_a_run_user_error_needs_no_observation() {
        let mut rig = medium_rig();
        rig.medium.run_error = Some(fixture_error("error.wrong_route"));
        let mut c = with_watch(Some(false));
        run_through(&mut rig, &mut c);
        assert_eq!(rig.broker.watch_calls, 0);
        assert_eq!(rig.broker.observed_calls, 0);
        assert_eq!(single(&c).title, strings::WRONG_PART_TITLE);
    }

    #[test]
    fn by_default_both_routes_watch() {
        // The switch starts on (DECISIONS 2026-12-03): the broker route says watch: true and the
        // medium route sends uninstall.watch before uninstall.run_user.
        let mut rig = Rig::new(
            Broker::new(prepared_for(Route::Broker, Some(QUIET))),
            Medium::new(),
        );
        let mut c = UninstallController::new();
        run_through(&mut rig, &mut c);
        assert_eq!(rig.broker.run_watch, Some(true));

        let mut rig = medium_rig();
        let mut c = UninstallController::new();
        run_through(&mut rig, &mut c);
        assert_eq!(rig.broker.watch_calls, 1);
        assert!(rig.broker.watch_before_run_user, "watch, then run_user");
    }

    #[test]
    fn with_the_switch_off_nothing_is_watched_and_the_line_says_why() {
        // The broker route says watch: false and the broker reports `setting_off`.
        let mut rig = Rig::new(
            Broker::new(prepared_for(Route::Broker, Some(QUIET))),
            Medium::new(),
        );
        rig.broker.run.trace = Some(TraceSummary::not_watched(TraceReason::SettingOff));
        let mut c = with_watch(Some(false));
        run_through(&mut rig, &mut c);
        assert_eq!(rig.broker.run_watch, Some(false));
        assert_eq!(
            text(&c).as_deref(),
            Some("Not watched: watching is off in Settings")
        );
        let trace = c.completed_outcome().and_then(|o| o.trace);
        assert_eq!(
            trace,
            Some(TraceSummary::not_watched(TraceReason::SettingOff))
        );
        assert!(
            incomplete_bar::<()>(trace.as_ref()).is_none(),
            "the user's choice is not warned about"
        );

        // The medium route sends no uninstall.watch; the broker has nothing to say.
        let mut rig = medium_rig();
        let mut c = with_watch(Some(false));
        run_through(&mut rig, &mut c);
        assert_eq!(rig.broker.watch_calls, 0);
        assert_eq!(rig.medium.run_calls, 1);
        assert_eq!(
            text(&c).as_deref(),
            Some("Not watched: watching is off in Settings")
        );
    }

    /// While the build's broker does not watch (`WATCH_SERVED`), nothing is asked and nothing said.
    #[test]
    fn a_build_whose_broker_does_not_watch_says_nothing_about_it() {
        let mut rig = Rig::new(
            Broker::new(prepared_for(Route::Broker, Some(QUIET))),
            Medium::new(),
        );
        let mut c = with_watch(None);
        run_through(&mut rig, &mut c);
        assert_eq!(
            rig.broker.run_watch,
            Some(true),
            "the default, which it ignores"
        );
        assert_eq!(text(&c), None);
        assert_eq!(c.completed_outcome().and_then(|o| o.trace), None);

        let mut rig = medium_rig();
        let mut c = with_watch(None);
        run_through(&mut rig, &mut c);
        assert_eq!(rig.broker.watch_calls, 0);
        assert_eq!(rig.medium.run_calls, 1);
        assert_eq!(text(&c), None);
    }

    /// T9: losses are said, and a broker without a summary leaves no line behind.
    #[test]
    fn gaps_are_said_and_a_silent_broker_leaves_no_line() {
        let mut rig = Rig::new(
            Broker::new(prepared_for(Route::Broker, Some(QUIET))),
            Medium::new(),
        );
        let gaps = summary(TraceState::WatchedWithGaps, 37, 1, 12);
        rig.broker.run.trace = Some(gaps);
        let mut c = with_watch(Some(true));
        run_through(&mut rig, &mut c);
        assert_eq!(
            text(&c).as_deref(),
            Some("Watched with gaps: Windows dropped 37 events")
        );
        assert!(incomplete_bar::<()>(Some(&gaps)).is_some());

        let mut rig = Rig::new(
            Broker::new(prepared_for(Route::Broker, Some(QUIET))),
            Medium::new(),
        );
        let mut c = with_watch(Some(true));
        run_through(&mut rig, &mut c);
        assert_eq!(c.watch(), WatchStatus::Unknown);
        assert_eq!(text(&c), None);
    }
}

// ---- the run's log (Uninstall step 4) -----------------------------------------------------------------

#[test]
fn the_run_log_says_what_each_step_reported_in_order_and_a_new_run_clears_it() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Broker, Some(QUIET))),
        Medium::new(),
    );
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);
    let log = c.log();
    assert!(!log.is_empty());
    let texts: Vec<&str> = log.iter().map(|l| l.text.as_str()).collect();
    // Windows' answer first, then the record with its count, then the run, then the scan.
    let at = |needle: &str| {
        texts
            .iter()
            .position(|t| t.contains(needle))
            .unwrap_or_else(|| panic!("no {needle:?} in {texts:?}"))
    };
    assert_eq!(log[at("approved elevation")].source, LogSource::Windows);
    let recorded = at("installation entr");
    assert!(texts[recorded].starts_with("Purge recorded "));
    let run = at("Run its own uninstaller: ");
    assert_eq!(log[run].source, LogSource::Uninstaller);
    assert!(recorded < run && run < at("Find its leftovers: "));
    // No line twice in a row.
    assert!(texts.windows(2).all(|w| w[0] != w[1]));
    // A new program starts with an empty log.
    let requests = c.begin(target());
    assert!(
        c.log()
            .iter()
            .all(|l| !l.text.contains("Find its leftovers"))
    );
    rig.pump(&mut c, requests);
}

#[test]
fn arp_grace_wait_updates_controller_state_and_stop_waiting_requests_stop_once() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Broker, None)),
        Medium::new(),
    );
    rig.broker.hold_run = true;
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);
    assert_eq!(c.arp_wait_secs(), None);
    assert!(c.stop_waiting().is_empty());

    // Enter ARP grace wait (180 s).
    c.on_progress(&Progress {
        request: purge_rpc::frame::RequestId(1),
        program_id: None,
        phase: "The uninstaller has finished. Waiting up to 3 minutes for Windows to remove \
                Qimage Ultimate from the installed programs list."
            .into(),
        done: 2,
        total: None,
        grace_wait_secs: Some(180),
    });
    assert!(!c.awaiting_prompt());
    assert_eq!(c.arp_wait_secs(), Some(180));
    assert!(!c.is_stopping_wait());

    // Clicking "Stop waiting" sends StopWait for Broker route once; repeated clicks are ignored.
    // Nothing is logged as "Stopped waiting" until the server confirms (M1).
    let stop = c.stop_waiting();
    assert_eq!(
        stop,
        vec![PipelineRequest::StopWait {
            route: Route::Broker
        }]
    );
    assert!(c.is_stopping_wait());
    assert!(c.stop_waiting().is_empty());
    assert!(
        !c.log().iter().any(|l| l.text == strings::LOG_STOP_WAITING),
        "must not log Stopped waiting before confirmation: {:?}",
        c.log()
    );

    // Server error / stopped:false re-enables the button and explains that the wait continues (M1).
    c.on_stop_wait(Err(CallError::Rpc(ErrorObject::method_not_found())));
    assert!(!c.is_stopping_wait(), "button re-enabled after error");
    assert_eq!(c.stop_wait_note(), Some(strings::STOP_WAIT_CONTINUED));

    // Retry and receive stopped: false -> re-enabled again.
    let retry_stop = c.stop_waiting();
    assert_eq!(
        retry_stop,
        vec![PipelineRequest::StopWait {
            route: Route::Broker
        }]
    );
    assert!(c.is_stopping_wait());
    assert_eq!(c.stop_wait_note(), None);
    c.on_stop_wait(Ok(purge_rpc::methods::StopWaitResult { stopped: false }));
    assert!(
        !c.is_stopping_wait(),
        "button re-enabled after stopped:false"
    );
    assert_eq!(c.stop_wait_note(), Some(strings::STOP_WAIT_CONTINUED));

    // Retry and receive stopped: true -> confirmed and logged!
    let final_stop = c.stop_waiting();
    assert_eq!(
        final_stop,
        vec![PipelineRequest::StopWait {
            route: Route::Broker
        }]
    );
    c.on_stop_wait(Ok(purge_rpc::methods::StopWaitResult { stopped: true }));
    assert!(c.is_stopping_wait());
    assert_eq!(c.stop_wait_note(), None);
    assert!(
        c.log().iter().any(|l| l.text == strings::LOG_STOP_WAITING),
        "confirmed stop should be logged: {:?}",
        c.log()
    );

    // End of grace wait clears the waiting state.
    c.on_progress(&Progress {
        request: purge_rpc::frame::RequestId(1),
        program_id: None,
        phase: "Stopped waiting after 12 s; Purge checks what is left anyway.".into(),
        done: 3,
        total: None,
        grace_wait_secs: Some(0),
    });
    assert_eq!(c.arp_wait_secs(), None);
    assert!(!c.is_stopping_wait());

    rig.release_run(&mut c);
    assert!(c.completed_outcome().is_some());
}

#[test]
fn pending_reboot_reports_restart_finishes_marks_run_ended_and_still_scans_forced() {
    let mut rig = Rig::new(
        Broker::new(prepared_for(Route::Broker, None)),
        Medium::new(),
    );
    rig.broker.run = run_result(0, "Success", false, false);
    rig.broker.run.pending_reboot = true;
    rig.broker.hold_run = true;
    let mut c = UninstallController::new();
    run_through(&mut rig, &mut c);

    // Release the run manually so we can inspect the emitted PipelineRequests directly.
    let reqs = c.on_run(Ok(rig.broker.run.clone()));
    assert!(
        reqs.iter().any(|r| matches!(
            r,
            PipelineRequest::RunEnded {
                removed: false,
                pending_reboot: true,
                ..
            }
        )),
        "{reqs:?}"
    );
    assert!(
        reqs.iter()
            .any(|r| matches!(r, PipelineRequest::Scan { forced: true, .. })),
        "leftovers review still proceeds in forced mode: {reqs:?}"
    );
    assert_eq!(c.state_of(UninstallStep::CheckGone), StepState::Warning);
    assert_eq!(
        c.detail_of(UninstallStep::CheckGone),
        Some(strings::PARTS_REMAIN_REBOOT)
    );
    assert!(
        c.notices()
            .iter()
            .any(|n| n.title == strings::REBOOT_FINISHES_TITLE),
        "{:?}",
        c.notices()
    );
    assert!(
        !c.notices()
            .iter()
            .any(|n| n.title == strings::STILL_INSTALLED_TITLE),
        "reboot-pending should not show generic still-installed notice: {:?}",
        c.notices()
    );

    rig.pump(&mut c, reqs);
    assert!(c.completed_outcome().is_some());
}
