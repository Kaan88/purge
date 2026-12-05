//! The forced removal's models (M4-FORCE-UI): the force flow never runs an uninstaller, its dialog
//! fires only once ticked and armed, a folder's refusal reaches the field and nothing is scanned,
//! and a cancelled Windows prompt leaves the page as an uninstall's does.

use std::time::{Duration, Instant};

use purge_model::ScanMode;
use purge_rpc::error::{ErrorData, ErrorObject};
use purge_rpc::methods::{
    PathRefusal, PrepareResult, Prepared, Route, ScanResult, UninstallerState,
};
use serde_json::json;

use super::*;
use crate::pipeline::page::{BarAction, PageEnv, PageRequest, UninstallPage};
use crate::pipeline::rig::{fixture, prepared_for, target, wire};
use crate::pipeline::uninstall::UninstallController;
use crate::pipeline::{CallError, LaunchResult, LaunchState, NoticeKind};

const DELAY: Duration = Duration::from_millis(400);

fn program() -> ForceTarget {
    ForceTarget::Program {
        target: target(),
        msi: true,
    }
}

fn folder(path: &str) -> ForceTarget {
    ForceTarget::Folder {
        path: path.parse().expect("a folder path"),
    }
}

fn prepared(state: UninstallerState) -> PrepareResult {
    let mut p: Prepared = prepared_for(Route::Broker, None);
    p.uninstaller = state;
    if !state.is_present() {
        p.command.clear();
    }
    PrepareResult {
        programs: vec![p],
        timings: None,
    }
}

/// A scan answer; `post` is a broker that (wrongly) answered a post-uninstall scan.
fn scan(post: bool) -> ScanResult {
    wire(json!({
        "scan_id": "s-0123456789abcdef",
        "mode": if post { "post" } else { "forced" },
        "app_name": "Notepad2",
        "baseline_trust": "Exact",
        "counts": { "safe": 0, "likely": 2, "weak": 1, "blocked": 0, "preselected": 0 },
        "warnings": [],
    }))
}

fn refused() -> CallError {
    CallError::Rpc(fixture::<ErrorObject>("error.runtime.path_refused"))
}

fn not_available() -> CallError {
    CallError::Rpc(ErrorObject::not_available_yet(
        purge_rpc::table::Method::LeftoversScan,
    ))
}

/// Whether a request would run anything of the program's.
fn runs(r: &PipelineRequest) -> bool {
    matches!(
        r,
        PipelineRequest::Run { .. }
            | PipelineRequest::RunUser { .. }
            | PipelineRequest::Observed { .. }
            | PipelineRequest::Route { .. }
            | PipelineRequest::Confirm(_)
    )
}

/// Answers every call `requests` holds the way `answer` picks, and collects every request made.
fn drive(
    c: &mut ForceController,
    mut requests: Vec<PipelineRequest>,
    answer: &mut dyn FnMut(&PipelineRequest) -> Option<Answer>,
) -> Vec<PipelineRequest> {
    let mut seen = Vec::new();
    while let Some(r) = requests.pop() {
        seen.push(r.clone());
        let next = match answer(&r) {
            Some(Answer::Launch(l)) => c.on_launch(l),
            Some(Answer::Prepare(p)) => c.on_prepare(p),
            Some(Answer::Scan(s)) => c.on_scan(s),
            None => vec![],
        };
        requests.extend(next);
    }
    seen
}

enum Answer {
    Launch(LaunchResult),
    Prepare(Result<PrepareResult, CallError>),
    Scan(Result<ScanResult, CallError>),
}

fn happy(r: &PipelineRequest) -> Option<Answer> {
    match r {
        PipelineRequest::Launch => Some(Answer::Launch(LaunchResult::started())),
        PipelineRequest::Prepare { .. } => {
            Some(Answer::Prepare(Ok(prepared(UninstallerState::Present))))
        }
        PipelineRequest::Scan { .. } | PipelineRequest::ScanPath { .. } => {
            Some(Answer::Scan(Ok(scan(false))))
        }
        _ => None,
    }
}

// ---- the program's forced removal ---------------------------------------------------------------

#[test]
fn a_programs_forced_removal_records_and_scans_forced_and_never_runs_anything() {
    let mut c = ForceController::new();
    let first = c.begin(program(), false);
    assert_eq!(first, vec![PipelineRequest::Launch]);
    let seen = drive(&mut c, first, &mut happy);
    assert!(!seen.iter().any(runs), "nothing runs: {seen:?}");
    assert!(seen.contains(&PipelineRequest::Prepare {
        program_id: target().program_id
    }));
    assert!(
        seen.iter()
            .any(|r| matches!(r, PipelineRequest::Scan { forced: true, .. })),
        "the scan asks for the forced mode: {seen:?}"
    );
    let Some(PipelineRequest::Completed(outcome)) = seen.last() else {
        panic!("it completes: {seen:?}")
    };
    assert_eq!(outcome.mode, ScanMode::Forced);
    assert!(outcome.session_id.is_some());
    assert_eq!(
        outcome.forced_removal,
        Some(ForcedRemoval::Program { msi: true })
    );
    let states: Vec<StepState> = c.rows().iter().map(|r| r.state).collect();
    assert_eq!(
        states,
        [
            StepState::Done,
            StepState::Skipped,
            StepState::Skipped,
            StepState::Done,
            StepState::Done
        ]
    );
    assert_eq!(c.rows()[1].title, strings::FORCE_STEP_TITLES[1]);
    assert!(
        c.rows()
            .iter()
            .all(|r| r.state != StepState::Failed && r.state != StepState::Warning),
        "the skipped steps are never failed"
    );
}

#[test]
fn whatever_the_answers_the_force_flow_never_asks_to_run_the_uninstaller() {
    let launches = [
        LaunchResult::started(),
        LaunchResult::of(LaunchState::Cancelled, ""),
        LaunchResult::of(LaunchState::Failed, "no"),
    ];
    let prepares = [
        Ok(prepared(UninstallerState::Present)),
        Ok(prepared(UninstallerState::NoCommand)),
        Ok(prepared(UninstallerState::FileMissing)),
        Err(CallError::link("gone", false)),
        Err(CallError::rpc(
            ErrorData::Runtime {
                message: "has no uninstall command".into(),
                refused: None,
                level: None,
            },
            "runtime",
        )),
    ];
    let scans = [
        Ok(scan(false)),
        Ok(scan(true)),
        Err(refused()),
        Err(not_available()),
        Err(CallError::Cancelled),
    ];
    for t in [program(), folder(r"D:\PortableApps\Notepad2")] {
        for l in &launches {
            for p in &prepares {
                for s in &scans {
                    let mut c = ForceController::new();
                    let first = c.begin(t.clone(), false);
                    let mut answer = |r: &PipelineRequest| match r {
                        PipelineRequest::Launch => Some(Answer::Launch(l.clone())),
                        PipelineRequest::Prepare { .. } => Some(Answer::Prepare(p.clone())),
                        PipelineRequest::Scan { .. } | PipelineRequest::ScanPath { .. } => {
                            Some(Answer::Scan(s.clone()))
                        }
                        _ => None,
                    };
                    let mut seen = drive(&mut c, first, &mut answer);
                    // And every bar's action after it, once.
                    for again in [c.retry(), c.start_over()] {
                        seen.extend(drive(&mut c, again, &mut answer));
                    }
                    assert!(!seen.iter().any(runs), "{t:?}: {seen:?}");
                    for r in &seen {
                        if let PipelineRequest::Scan { forced, .. } = r {
                            assert!(*forced, "a forced removal's scan is forced");
                        }
                        if let PipelineRequest::Completed(o) = r {
                            assert_eq!(o.mode, ScanMode::Forced, "the page never ticks");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_program_with_no_command_tells_the_programs_page_and_still_scans_forced() {
    let mut c = ForceController::new();
    c.begin(program(), true);
    let out = c.on_prepare(Ok(prepared(UninstallerState::NoCommand)));
    assert_eq!(
        out[0],
        PipelineRequest::UninstallerState {
            program_id: target().program_id,
            state: UninstallerState::NoCommand
        }
    );
    assert!(matches!(out[1], PipelineRequest::Scan { forced: true, .. }));
}

#[test]
fn a_post_mode_answer_still_reaches_the_leftovers_page_as_forced() {
    let mut c = ForceController::new();
    c.begin(folder(r"D:\Tools\Thing"), true);
    let out = c.on_scan(Ok(scan(true)));
    let [PipelineRequest::Completed(o)] = out.as_slice() else {
        panic!("{out:?}")
    };
    assert_eq!(o.mode, ScanMode::Forced);
    assert_eq!(o.session_id, None, "a folder has no session");
    assert_eq!(o.target.program_name, "Notepad2", "the broker's app name");
    assert_eq!(o.target.program_id, folder_placeholder());
}

// ---- the folder ---------------------------------------------------------------------------------

#[test]
fn a_folder_is_scanned_by_path_with_its_two_steps() {
    let mut c = ForceController::new();
    let out = c.begin(folder(r"D:\PortableApps\Notepad2"), true);
    assert_eq!(
        out,
        vec![PipelineRequest::ScanPath {
            path: r"D:\PortableApps\Notepad2".parse().expect("a path")
        }]
    );
    let titles: Vec<&str> = c.rows().iter().map(|r| r.title).collect();
    assert_eq!(titles, strings::FOLDER_STEP_TITLES);
    c.on_progress(&wire(
        json!({ "request": 1, "phase": "Reading the folder", "done": 0, "total": 2 }),
    ));
    assert_eq!(c.rows()[0].state, StepState::Active);
    c.on_progress(&wire(
        json!({ "request": 1, "phase": "Finding leftovers", "done": 1, "total": 2 }),
    ));
    assert_eq!(c.rows()[0].state, StepState::Done);
    assert_eq!(c.rows()[1].state, StepState::Active);
    c.on_scan(Ok(scan(false)));
    assert!(c.rows().iter().all(|r| r.state == StepState::Done));
}

#[test]
fn a_refused_folder_goes_back_to_the_dialog_in_the_brokers_words_and_nothing_follows() {
    let mut c = ForceController::new();
    c.begin(folder(r"C:\Program Files\Git"), true);
    let out = c.on_scan(Err(refused()));
    assert_eq!(
        out,
        vec![PipelineRequest::PathRefused {
            path: r"C:\Program Files\Git".into(),
            message: "This folder belongs to Git, which is installed. Use Uninstall.".into(),
        }]
    );
    assert!(!c.is_busy());
    assert_eq!(c.rows()[0].state, StepState::Warning);
    assert!(c.completed_outcome().is_none());
    // The bar offers nothing that would scan it again.
    assert!(c.notices().iter().all(|n| !n.can_retry && !n.can_force));
    // A late answer is not waited for.
    assert!(c.on_scan(Ok(scan(false))).is_empty());
}

#[test]
fn a_refusal_without_words_says_its_reason_code() {
    let mut c = ForceController::new();
    c.begin(folder(r"C:\Windows\Temp"), true);
    let e = CallError::rpc(
        ErrorData::Runtime {
            message: String::new(),
            refused: Some(PathRefusal::DenyListed),
            level: None,
        },
        "runtime",
    );
    let out = c.on_scan(Err(e));
    assert_eq!(
        out,
        vec![PipelineRequest::PathRefused {
            path: r"C:\Windows\Temp".into(),
            message: "This is a Windows folder.".into(),
        }]
    );
}

#[test]
fn a_broker_without_the_engine_side_says_not_available_yet() {
    let mut c = ForceController::new();
    c.begin(folder(r"D:\Tools\Thing"), true);
    let out = c.on_scan(Err(not_available()));
    assert!(out.is_empty(), "no refusal, no dialog: {out:?}");
    let [n] = c.notices() else {
        panic!("{:?}", c.notices())
    };
    assert_eq!(n.title, strings::NOT_AVAILABLE_TITLE);
    assert!(n.message.contains("not available yet in this version"));
    assert_eq!(n.kind, NoticeKind::Info);
}

// ---- the Windows prompt -------------------------------------------------------------------------

#[test]
fn a_cancelled_windows_prompt_leaves_the_page_as_an_uninstalls_does() {
    for declined in [false, true] {
        let launch = LaunchResult {
            declined_explanation: declined,
            ..LaunchResult::of(LaunchState::Cancelled, "")
        };
        let mut u = UninstallController::new();
        u.begin(target());
        let u_out = u.on_launch(launch.clone());
        let mut f = ForceController::new();
        f.begin(program(), false);
        let f_out = f.on_launch(launch);
        assert_eq!(f_out, u_out);
        let shape = |n: &[UninstallNotice]| {
            n.iter()
                .map(|n| (n.kind, n.title.clone(), n.message.clone(), n.can_retry))
                .collect::<Vec<_>>()
        };
        assert_eq!(shape(f.notices()), shape(u.notices()));
        assert_eq!(
            (f.rows()[0].state, f.rows()[0].detail.as_deref()),
            (
                u.state_of(UninstallStep::Record),
                u.detail_of(UninstallStep::Record)
            )
        );
        assert!(!f.is_busy() && !u.is_busy());
        // "Try again" asks again.
        assert_eq!(f.retry(), vec![PipelineRequest::Launch]);
    }
}

// ---- the dialog ---------------------------------------------------------------------------------

#[test]
fn the_primary_button_waits_for_the_box_and_the_delay() {
    let t0 = Instant::now();
    let mut d = ForceDialog::program(target(), false, ForceProgramIntent::Remove, DELAY);
    assert_eq!(d.title(), "Force remove App?");
    assert!(d.confirm(t0 + DELAY * 10, "").is_none(), "never drawn");
    d.drawn(t0);
    assert!(!d.primary_enabled(t0 + DELAY * 2), "not ticked");
    assert!(d.confirm(t0 + DELAY * 2, "").is_none());
    d.toggle_understood();
    assert!(!d.primary_enabled(t0 + DELAY / 2), "too soon");
    assert!(d.confirm(t0 + DELAY / 2, "").is_none());
    assert_eq!(
        d.confirm(t0 + DELAY, ""),
        Some(ForceTarget::Program {
            target: target(),
            msi: false
        })
    );
    d.toggle_understood();
    assert!(d.confirm(t0 + DELAY * 3, "").is_none(), "unticked again");
    // Covered by another dialog: it waits again.
    d.toggle_understood();
    d.covered();
    assert!(!d.primary_enabled(t0 + DELAY * 4));
}

#[test]
fn a_folder_that_fails_the_first_check_is_said_under_the_field_and_nothing_is_sent() {
    let t0 = Instant::now();
    let mut d = ForceDialog::folder(DELAY);
    d.drawn(t0);
    d.toggle_understood();
    let t = t0 + DELAY;
    for bad in [
        "",
        "   ",
        "PortableApps",
        r"\\server\share\x",
        r"C:\a\b:stream",
        "C:",
    ] {
        assert!(d.confirm(t, bad).is_none(), "{bad:?}");
        assert!(d.error().is_some(), "{bad:?} says why");
    }
    assert_eq!(d.error(), Some(strings::FORCE_PATH_NOT_LOCAL));
    d.path_edited();
    assert_eq!(d.error(), None);
    assert_eq!(
        d.confirm(t, r#" "D:/PortableApps/Notepad2" "#),
        Some(folder(r"D:\PortableApps\Notepad2")),
        "quotes go, / is read as \\"
    );
}

#[test]
fn a_refused_folder_opens_the_dialog_again_with_its_path_and_the_words() {
    let d = ForceDialog::refused(r"C:\Program Files\Git", "belongs to Git", DELAY);
    assert!(d.is_folder());
    assert_eq!(d.start_text(), r"C:\Program Files\Git");
    assert_eq!(d.error(), Some("belongs to Git"));
    assert!(!d.understood(), "the box is ticked again");
}

// ---- the page -----------------------------------------------------------------------------------

#[test]
fn the_page_runs_a_forced_removal_with_its_own_stepper_and_hands_the_scan_over() {
    let env = PageEnv::default();
    let mut p = UninstallPage::new();
    let out = p.begin_force(program(), env);
    assert!(out.contains(&PageRequest::Pipeline(PipelineRequest::Launch)));
    assert!(p.is_forcing() && p.is_busy());
    let out = p.on_launch(LaunchResult::started(), env);
    assert!(
        out.iter()
            .any(|r| matches!(r, PageRequest::Pipeline(PipelineRequest::Prepare { .. })))
    );
    p.on_prepare(Ok(prepared(UninstallerState::Present)), env);
    let v = p.view(env);
    assert_eq!(v.steps[1].title, "Uninstaller not run (forced removal)");
    assert_eq!(v.steps[1].state, StepState::Skipped);
    assert_eq!(v.command, None, "no command: nothing runs");
    assert!(!v.quiet_row);
    let out = p.on_scan(Ok(scan(false)), env);
    let handed = out.iter().find_map(|r| match r {
        PageRequest::ShowLeftovers {
            outcome,
            with_broker,
            ..
        } => Some((outcome.clone(), *with_broker)),
        _ => None,
    });
    let (outcome, with_broker) = handed.expect("the scan goes to the Leftovers page");
    assert!(with_broker);
    assert_eq!(outcome.mode, ScanMode::Forced);
    assert!(p.ready());
    assert_eq!(p.work_name(), "the forced removal of App");
}

#[test]
fn an_uninstall_whose_uninstaller_cannot_run_offers_force_remove_and_runs_nothing() {
    let env = PageEnv::default();
    let mut p = UninstallPage::new();
    p.begin([target()], env);
    p.on_launch(LaunchResult::started(), env);
    let out = p.on_prepare(Ok(prepared(UninstallerState::FileMissing)), env);
    assert!(
        out.iter().all(|r| !matches!(
            r,
            PageRequest::Pipeline(PipelineRequest::Confirm(_) | PipelineRequest::Run { .. })
        )),
        "{out:?}"
    );
    assert!(
        out.contains(&PageRequest::Pipeline(PipelineRequest::UninstallerState {
            program_id: target().program_id,
            state: UninstallerState::FileMissing
        }))
    );
    let v = p.view(env);
    let bar = v
        .bars
        .iter()
        .find(|b| b.title == strings::NO_UNINSTALLER_TITLE)
        .expect("a bar says why");
    assert!(bar.message.starts_with(strings::UNINSTALLER_MISSING));
    assert!(
        bar.buttons
            .iter()
            .any(|b| b.action == BarAction::ForceRemove)
    );
    assert!(!p.is_busy());
}

#[test]
fn the_uninstall_takes_the_page_back_with_the_link_the_forced_removal_held() {
    let env = PageEnv::default();
    let mut p = UninstallPage::new();
    p.begin_force(folder(r"D:\Tools\Thing"), env);
    p.on_launch(LaunchResult::started(), env);
    p.on_scan(Err(refused()), env);
    assert!(p.holds_broker_work());
    let out = p.begin([target()], env);
    assert!(!p.is_forcing());
    assert!(
        out.iter()
            .any(|r| matches!(r, PageRequest::Pipeline(PipelineRequest::Prepare { .. }))),
        "no new launch: the link came along: {out:?}"
    );
}
