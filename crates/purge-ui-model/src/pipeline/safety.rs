//! The run's Safety net card (DESIGN_1_0 step 4; mockup rev 4 `running`): the restore point's
//! actual outcome, quarantine first, and the way back. The guarantees say "In place", never
//! "Done" (TOOLKIT_ANSWERS TK-16 Final); only a restore point that was made is done. A reader
//! hears each row as "State: sentence[, figure]".

use purge_model::exec::session::RestorePointOutcome;
use purge_rpc::methods::RestorePoint;

/// A row's state, its glyph and its first word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyState {
    /// Something that happened: the restore point was made.
    Done,
    /// A guarantee that holds for this run.
    InPlace,
    /// Comes at the cleanup step (the restore point before the move).
    Planned,
    /// It did not happen as asked, and why (throttled, off, failed).
    Warning,
    /// Turned off for this run.
    Off,
}

impl SafetyState {
    /// The row's first word for a reader.
    pub fn word(self) -> &'static str {
        match self {
            SafetyState::Done => "Done",
            SafetyState::InPlace => "In place",
            SafetyState::Planned => "Planned",
            SafetyState::Warning => "Attention",
            SafetyState::Off => "Off",
        }
    }
}

/// One row of the Safety net.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyRow {
    /// Its state.
    pub state: SafetyState,
    /// Its sentence.
    pub text: String,
    /// The figure at its right, when it has one.
    pub figure: Option<String>,
}

impl SafetyRow {
    /// What a reader hears: "In place: Leftovers go to quarantine first".
    pub fn said(&self) -> String {
        match &self.figure {
            Some(f) => format!("{}: {}, {f}", self.state.word(), self.text),
            None => format!("{}: {}", self.state.word(), self.text),
        }
    }
}

/// The card's title, and the list's name.
pub const TITLE: &str = "Safety net";
/// Quarantine first.
pub const QUARANTINE_FIRST: &str = "Leftovers go to quarantine first";

/// The way back while files are held, and when they become eligible for deletion.
pub fn put_back(days: u32) -> String {
    format!("Put back held files from History; eligible for deletion after {days} days")
}

/// The days quarantined files can be put back (the vault's retention for files).
pub const PUT_BACK_DAYS: u32 = 30;

/// The rows: the restore point (`policy` before the move; `outcome` after it, with `made_at`, the
/// time the UI saw it, for a made one), quarantine first, and the way back.
pub fn rows(
    policy: RestorePoint,
    outcome: Option<&RestorePointOutcome>,
    made_at: Option<&str>,
) -> Vec<SafetyRow> {
    let restore = match outcome {
        Some(RestorePointOutcome::Created { .. }) => SafetyRow {
            state: SafetyState::Done,
            text: match made_at {
                Some(at) => format!("Restore point made at {at}"),
                None => "Restore point made".to_owned(),
            },
            figure: None,
        },
        Some(RestorePointOutcome::Throttled) => SafetyRow {
            state: SafetyState::Warning,
            text: "No new restore point: Windows made one in the last 24 hours".to_owned(),
            figure: None,
        },
        Some(RestorePointOutcome::Disabled) => SafetyRow {
            state: SafetyState::Warning,
            text: "No restore point: System Restore is turned off".to_owned(),
            figure: None,
        },
        Some(RestorePointOutcome::Failed { os_error }) => SafetyRow {
            state: SafetyState::Warning,
            text: format!(
                "The restore point failed (error {os_error}); quarantine still holds the items"
            ),
            figure: None,
        },
        Some(RestorePointOutcome::NotRequested) => SafetyRow {
            state: SafetyState::Off,
            text: "No restore point was needed for this cleanup".to_owned(),
            figure: None,
        },
        None => match policy {
            RestorePoint::Off => SafetyRow {
                state: SafetyState::Off,
                text: "No restore point for this cleanup".to_owned(),
                figure: None,
            },
            RestorePoint::HighRisk => SafetyRow {
                state: SafetyState::Planned,
                text: "Restore point before high-risk changes".to_owned(),
                figure: None,
            },
            RestorePoint::Always => SafetyRow {
                state: SafetyState::Planned,
                text: "Restore point before the cleanup".to_owned(),
                figure: None,
            },
        },
    };
    vec![
        restore,
        SafetyRow {
            state: SafetyState::InPlace,
            text: QUARANTINE_FIRST.to_owned(),
            figure: None,
        },
        SafetyRow {
            state: SafetyState::InPlace,
            text: put_back(PUT_BACK_DAYS),
            figure: None,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guarantees_are_in_place_and_only_a_made_restore_point_is_done() {
        let before = rows(RestorePoint::HighRisk, None, None);
        let said: Vec<_> = before.iter().map(SafetyRow::said).collect();
        assert_eq!(
            said,
            [
                "Planned: Restore point before high-risk changes",
                "In place: Leftovers go to quarantine first",
                "In place: Put back held files from History; eligible for deletion after 30 days",
            ]
        );
        assert!(before.iter().all(|r| r.state != SafetyState::Done));
        let made = rows(
            RestorePoint::HighRisk,
            Some(&RestorePointOutcome::Created { sequence: 7 }),
            Some("10:41"),
        );
        assert_eq!(made[0].said(), "Done: Restore point made at 10:41");
        assert_eq!(made[1].state, SafetyState::InPlace);
    }

    #[test]
    fn a_restore_point_that_did_not_happen_says_why() {
        for (outcome, words) in [
            (RestorePointOutcome::Throttled, "last 24 hours"),
            (RestorePointOutcome::Disabled, "turned off"),
            (RestorePointOutcome::Failed { os_error: 5 }, "error 5"),
        ] {
            let r = &rows(RestorePoint::Always, Some(&outcome), None)[0];
            assert_eq!(r.state, SafetyState::Warning);
            assert!(r.text.contains(words), "{}", r.text);
        }
        assert_eq!(
            rows(RestorePoint::Off, None, None)[0].state,
            SafetyState::Off
        );
    }
}
