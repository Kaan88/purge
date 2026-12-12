//! The Uninstall page's stepper (DESIGN_1_0 step 4; mockup rev 4 `stepper`): six stages across
//! the page, from the pipeline's five steps and the leftovers review. The pipeline reports
//! Record, Run, CheckGone, FindLeftovers and Ready; the mockup draws Recorded, Installer data,
//! Uninstaller running, Checked gone, Leftovers and Review. "Installer data" is read from what
//! the record step delivered (the uninstaller's signer and its quiet command), and "Review" is the
//! leftovers review, the user's turn. A forced removal keeps its own steps (FORCE_STEP_*, a
//! folder's two) and ends at Review the same way.
//!
//! The drawing is the toolkit's `stepper` (TK-20); this module says what each stage shows and
//! nothing about how.

use super::page::{StepRow, UninstallPageView};
use super::strings;
use super::{StepState, UninstallStep};

/// A stage's state, as the toolkit's `stepper::State` has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageState {
    /// Finished well.
    Done,
    /// Working now (the pipeline's Active).
    Busy,
    /// Waiting for the user: the review.
    Current,
    /// Not reached.
    Pending,
    /// Finished with something to look at.
    Warning,
    /// Finished badly.
    Failed,
    /// Passed over on purpose.
    Skipped,
}

impl StageState {
    fn of(state: StepState) -> StageState {
        match state {
            StepState::Done => StageState::Done,
            StepState::Active => StageState::Busy,
            StepState::Pending => StageState::Pending,
            StepState::Warning => StageState::Warning,
            StepState::Failed => StageState::Failed,
            StepState::Skipped => StageState::Skipped,
        }
    }

    /// Whether the flow has got here.
    pub fn reached(self) -> bool {
        self != StageState::Pending
    }
}

/// The glyph in a stage's mark (the toolkit's `glyph` constants of the same names).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageGlyph {
    /// Recorded.
    Save,
    /// Installer data.
    Box,
    /// The uninstaller.
    Play,
    /// Checked gone.
    View,
    /// Leftovers.
    Search,
    /// Review.
    Shield,
}

/// Which stage of the six is which; the forced steps are named by their place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageKind {
    /// A step of the pipeline.
    Step(UninstallStep),
    /// The installer data read by the record step.
    InstallerData,
    /// The leftovers review.
    Review,
    /// A forced removal's step, by its index.
    Forced(usize),
}

/// One stage as the stepper shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    /// What it stands for.
    pub kind: StageKind,
    /// Its label under the mark (mockup rev 4's words).
    pub label: &'static str,
    /// The glyph in its mark.
    pub glyph: StageGlyph,
    /// Its state.
    pub state: StageState,
    /// The line under the label; `None` shows the state's word ("Pending").
    pub detail: Option<String>,
}

/// Where the leftovers review stands, for the last stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewStage {
    /// The scan is not in yet.
    NotYet,
    /// The review (or the move it leads to) is on screen: the user's turn.
    Reviewing,
    /// The review ended with a move (or its result).
    Done,
    /// The review ended without one: skipped or nothing found.
    Skipped,
    /// The move was interrupted (the administrator part ended): what moved is unknown, so
    /// neither "moved" nor "nothing moved".
    Interrupted,
}

/// The six labels of an uninstall's stepper (mockup rev 4).
pub const LABELS: [&str; 6] = [
    "Recorded",
    "Installer data",
    "Uninstaller running",
    "Checked gone",
    "Leftovers",
    "Review",
];

const GLYPHS: [StageGlyph; 6] = [
    StageGlyph::Save,
    StageGlyph::Box,
    StageGlyph::Play,
    StageGlyph::View,
    StageGlyph::Search,
    StageGlyph::Shield,
];

/// The run stage's label while the security prompt is up: nothing runs yet, so not "running".
pub const RUN_LABEL_PROMPT: &str = "Uninstaller";
/// The run stage's line while the security prompt is up (the command card says the code).
pub const RUN_DETAIL_PROMPT: &str = "Waiting for your OK";
/// The run stage's label while waiting for Windows to remove the program from the installed list
/// after the uninstaller process tree has exited.
pub const RUN_LABEL_WAITING: &str = "Uninstaller finished";
/// The run stage's line while waiting for Windows to remove the program from the installed list.
pub const RUN_DETAIL_WAITING: &str = "Waiting for Windows to update its list";

/// The review stage's line after an interrupted move: the result is not known.
pub const REVIEW_INTERRUPTED: &str = "Interrupted · result unknown";
/// The review stage's line while it is the user's turn.
pub const REVIEW_DETAIL: &str = "Choose items";
/// The review stage's line once a move is done.
pub const REVIEW_MOVED: &str = "Items moved";
/// The review stage's line once it ended without a move.
pub const REVIEW_SKIPPED: &str = "Nothing moved";

fn detail(row: Option<&StepRow>) -> Option<String> {
    row.and_then(|r| r.detail.clone()).filter(|d| !d.is_empty())
}

fn review(state: ReviewStage, ready: bool) -> (StageState, Option<String>) {
    match state {
        ReviewStage::NotYet if ready => (StageState::Current, Some(REVIEW_DETAIL.to_owned())),
        ReviewStage::NotYet => (StageState::Pending, None),
        ReviewStage::Reviewing => (StageState::Current, Some(REVIEW_DETAIL.to_owned())),
        ReviewStage::Done => (StageState::Done, Some(REVIEW_MOVED.to_owned())),
        ReviewStage::Skipped => (StageState::Skipped, Some(REVIEW_SKIPPED.to_owned())),
        ReviewStage::Interrupted => (StageState::Warning, Some(REVIEW_INTERRUPTED.to_owned())),
    }
}

/// The installer data stage: done once the record step is, with what it read (the quiet
/// uninstaller and the signer); skipped or failed with the record step.
fn installer_data(record: StepState, quiet: bool, signed: bool) -> (StageState, Option<String>) {
    match record {
        StepState::Done | StepState::Warning => (
            StageState::Done,
            Some(strings::installer_data(quiet, signed)),
        ),
        StepState::Failed => (StageState::Skipped, None),
        StepState::Skipped => (StageState::Skipped, None),
        StepState::Active | StepState::Pending => (StageState::Pending, None),
    }
}

/// The stages of the run on the page. `quiet` and `signed` are what the record step read (the
/// installer data); `forced` says the steps are a forced removal's (shown one to one, then the
/// review).
pub fn stages(
    view: &UninstallPageView,
    forced: bool,
    quiet: bool,
    signed: bool,
    review_at: ReviewStage,
) -> Vec<Stage> {
    let row = |step: UninstallStep| view.steps.iter().find(|r| r.step == step);
    let ready = row(UninstallStep::Ready).is_some_and(|r| r.state == StepState::Done);
    if forced || view.steps.len() != UninstallStep::ALL.len() {
        let mut out: Vec<Stage> = view
            .steps
            .iter()
            .enumerate()
            // A forced program's last step is its "Ready", which the review stands for.
            .filter(|(_, r)| r.step != UninstallStep::Ready)
            .map(|(k, r)| Stage {
                kind: StageKind::Forced(k),
                label: r.short,
                glyph: GLYPHS[[0, 2, 3, 4, 4][k.min(4)]],
                state: StageState::of(r.state),
                detail: r.detail.clone().filter(|d| !d.is_empty()),
            })
            .collect();
        let done = view
            .steps
            .last()
            .is_some_and(|r| r.state == StepState::Done);
        let (state, detail) = review(review_at, done);
        out.push(Stage {
            kind: StageKind::Review,
            label: LABELS[5],
            glyph: StageGlyph::Shield,
            state,
            detail,
        });
        return out;
    }
    let state = |step: UninstallStep| row(step).map_or(StepState::Pending, |r| r.state);
    let record = state(UninstallStep::Record);
    let (data_state, data_detail) = installer_data(record, quiet, signed);
    let (review_state, review_detail) = review(review_at, ready);
    let plain = |k: usize, step: UninstallStep| Stage {
        kind: StageKind::Step(step),
        label: LABELS[k],
        glyph: GLYPHS[k],
        state: StageState::of(state(step)),
        detail: detail(row(step)),
    };
    vec![
        plain(0, UninstallStep::Record),
        Stage {
            kind: StageKind::InstallerData,
            label: LABELS[1],
            glyph: GLYPHS[1],
            state: data_state,
            detail: data_detail,
        },
        if view.awaiting_prompt && state(UninstallStep::Run) == StepState::Active {
            // The broker's prompt is up and nothing has started: the user's turn, not a run.
            Stage {
                kind: StageKind::Step(UninstallStep::Run),
                label: RUN_LABEL_PROMPT,
                glyph: GLYPHS[2],
                state: StageState::Current,
                detail: Some(RUN_DETAIL_PROMPT.to_owned()),
            }
        } else if view.arp_wait_secs.is_some() && state(UninstallStep::Run) == StepState::Active {
            // The uninstaller process tree has finished; Purge waits for Windows to update its list.
            Stage {
                kind: StageKind::Step(UninstallStep::Run),
                label: RUN_LABEL_WAITING,
                glyph: GLYPHS[2],
                state: StageState::Busy,
                detail: Some(if view.stopping_wait {
                    strings::STOPPING_WAIT.to_owned()
                } else {
                    RUN_DETAIL_WAITING.to_owned()
                }),
            }
        } else {
            plain(2, UninstallStep::Run)
        },
        plain(3, UninstallStep::CheckGone),
        plain(4, UninstallStep::FindLeftovers),
        Stage {
            kind: StageKind::Review,
            label: LABELS[5],
            glyph: GLYPHS[5],
            state: review_state,
            detail: review_detail,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(step: UninstallStep, state: StepState, detail: Option<&str>) -> StepRow {
        let k = UninstallStep::ALL.iter().position(|s| *s == step).unwrap();
        StepRow {
            step,
            title: strings::STEP_TITLES[k],
            short: strings::STEP_SHORT[k],
            state,
            glyph: strings::GLYPH_PENDING,
            detail: detail.map(str::to_owned),
        }
    }

    fn view(states: [StepState; 5]) -> UninstallPageView {
        let env = crate::pipeline::page::PageEnv {
            check_running: false,
            leftovers_changing: false,
            leftovers_on_screen: false,
            leftovers_reviewing: false,
        };
        let mut v = crate::pipeline::UninstallPage::new().view(env);
        v.steps = UninstallStep::ALL
            .iter()
            .zip(states)
            .map(|(s, st)| row(*s, st, None))
            .collect();
        v
    }

    #[test]
    fn six_stages_in_the_mockups_words_with_the_run_busy() {
        use StepState::*;
        let v = view([Done, Active, Pending, Pending, Pending]);
        let s = stages(&v, false, true, true, ReviewStage::NotYet);
        let labels: Vec<_> = s.iter().map(|s| s.label).collect();
        assert_eq!(labels, LABELS);
        let states: Vec<_> = s.iter().map(|s| s.state).collect();
        use StageState as S;
        assert_eq!(
            states,
            [
                S::Done,
                S::Done,
                S::Busy,
                S::Pending,
                S::Pending,
                S::Pending
            ]
        );
        assert_eq!(s[1].detail.as_deref(), Some("Quiet uninstaller · signed"));
        assert_eq!(s[3].detail, None, "a pending stage shows its state word");
    }

    #[test]
    fn the_security_prompt_is_the_users_turn_not_a_run() {
        use StepState::*;
        let mut v = view([Done, Active, Pending, Pending, Pending]);
        v.awaiting_prompt = true;
        let s = stages(&v, false, true, true, ReviewStage::NotYet);
        assert_eq!(s[2].state, StageState::Current);
        assert_eq!(s[2].label, RUN_LABEL_PROMPT);
        assert!(!s[2].label.contains("running"));
        assert_eq!(s[2].detail.as_deref(), Some(RUN_DETAIL_PROMPT));
        // Once the uninstaller reports, it runs.
        v.awaiting_prompt = false;
        let s = stages(&v, false, true, true, ReviewStage::NotYet);
        assert_eq!((s[2].state, s[2].label), (StageState::Busy, LABELS[2]));

        // Once the uninstaller exits and Purge waits for the ARP entry, stage 3 switches to the
        // waiting state.
        v.arp_wait_secs = Some(180);
        let s = stages(&v, false, false, false, ReviewStage::NotYet);
        assert_eq!(s[2].state, StageState::Busy);
        assert_eq!(s[2].label, RUN_LABEL_WAITING);
        assert_eq!(s[2].detail.as_deref(), Some(RUN_DETAIL_WAITING));

        v.stopping_wait = true;
        let s = stages(&v, false, false, false, ReviewStage::NotYet);
        assert_eq!(s[2].detail.as_deref(), Some(strings::STOPPING_WAIT));
    }

    #[test]
    fn the_review_is_the_users_turn_then_done_or_skipped() {
        use StepState::*;
        let v = view([Done, Done, Done, Done, Done]);
        let s = stages(&v, false, false, false, ReviewStage::Reviewing);
        assert_eq!(s[5].state, StageState::Current);
        assert_eq!(s[5].detail.as_deref(), Some(REVIEW_DETAIL));
        assert_eq!(
            s[1].detail.as_deref(),
            Some("Interactive uninstaller · not signed")
        );
        let s = stages(&v, false, false, false, ReviewStage::Done);
        assert_eq!(s[5].state, StageState::Done);
        let s = stages(&v, false, false, false, ReviewStage::Skipped);
        assert_eq!(s[5].state, StageState::Skipped);
        // An interrupted move is neither moved nor skipped: its result is unknown.
        let s = stages(&v, false, false, false, ReviewStage::Interrupted);
        assert_eq!(s[5].state, StageState::Warning);
        assert_eq!(s[5].detail.as_deref(), Some(REVIEW_INTERRUPTED));
        // The scan in and the leftovers page not yet shown: still the user's turn.
        let s = stages(&v, false, false, false, ReviewStage::NotYet);
        assert_eq!(s[5].state, StageState::Current);
    }

    #[test]
    fn a_failed_record_skips_the_installer_data_and_a_failed_run_says_so() {
        use StepState::*;
        let v = view([Failed, Pending, Pending, Pending, Pending]);
        let s = stages(&v, false, false, false, ReviewStage::NotYet);
        assert_eq!(s[0].state, StageState::Failed);
        assert_eq!(s[1].state, StageState::Skipped);
        let v = view([Done, Failed, Pending, Pending, Pending]);
        let s = stages(&v, false, false, true, ReviewStage::NotYet);
        assert_eq!(s[2].state, StageState::Failed);
    }

    #[test]
    fn a_forced_removal_keeps_its_steps_and_ends_at_the_review() {
        use StepState::*;
        let mut v = view([Done, Skipped, Skipped, Done, Done]);
        for (r, short) in v.steps.iter_mut().zip(strings::FORCE_STEP_SHORT) {
            r.short = short;
        }
        let s = stages(&v, true, false, false, ReviewStage::Reviewing);
        let labels: Vec<_> = s.iter().map(|s| s.label).collect();
        assert_eq!(
            labels,
            [
                "Record",
                "Not run",
                "Not checked",
                "Find leftovers",
                "Review"
            ]
        );
        assert_eq!(s[1].state, StageState::Skipped);
        assert_eq!(s[4].state, StageState::Current);
        // A folder's two steps.
        v.steps.truncate(2);
        v.steps[0].short = strings::FOLDER_STEP_SHORT[0];
        v.steps[1].short = strings::FOLDER_STEP_SHORT[1];
        let s = stages(&v, true, false, false, ReviewStage::NotYet);
        assert_eq!(s.len(), 3);
        assert_eq!(s[2].label, "Review");
    }
}
