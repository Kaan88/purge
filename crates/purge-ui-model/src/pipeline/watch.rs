//! The watch of the uninstaller as the window shows it (M5-UI, docs/M5_PLAN.md §1, "How the user sees
//! it"): the Run step's line (`TraceStatusText`), the Leftovers page's bar when the watch had gaps or
//! did not run, and the History line (`HTraceText`).
//!
//! The broker watches; the window only reports what it said. A watch never stops or delays the
//! uninstall (T1), so nothing here can fail a run: a refused or failed watch is a line and a bar.

use purge_model::{TraceReason, TraceState, TraceSummary};

use crate::info_bar::{InfoBar, Severity};

/// The Run step's line while the uninstaller runs and the broker watches it.
pub const WATCHING: &str = "Watching what the uninstaller changes";
/// Help for the count shown after a watch.
pub const COUNT_HINT: &str =
    "Some ways of deleting files leave no trace, so this can miss changes.";
/// The Leftovers page's bar, when the watch had gaps or did not run although it was on.
pub const INCOMPLETE_TITLE: &str = "Watching was incomplete";
/// The bar's text.
pub const INCOMPLETE_MESSAGE: &str =
    "Some changes the uninstaller made may be missing from this list.";

/// How the watch of the run on screen stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WatchStatus {
    /// Nothing to say: no run yet, a forced removal (nothing runs), or a broker that did not report.
    #[default]
    Unknown,
    /// The Settings switch is off: the run is not watched.
    Off,
    /// The uninstaller runs and the broker watches it.
    Watching,
    /// The broker's account of the watch, once the run ended (or its refusal to start one).
    Reported(TraceSummary),
}

impl WatchStatus {
    /// What the window says about it; `None` hides the line.
    pub fn text(&self) -> Option<String> {
        match self {
            WatchStatus::Unknown => None,
            WatchStatus::Off => Some(not_watched_text(Some(TraceReason::SettingOff))),
            WatchStatus::Watching => Some(WATCHING.to_owned()),
            WatchStatus::Reported(summary) => Some(summary_text(summary)),
        }
    }

    /// The Run step's help when the watch line shows a count.
    pub fn count_hint(&self) -> Option<&'static str> {
        match self {
            Self::Reported(summary)
                if summary.state == TraceState::Watched && !summary.has_gaps() =>
            {
                Some(COUNT_HINT)
            }
            _ => None,
        }
    }

    /// The summary the Leftovers page and History are given: the broker's, or "not watched, the
    /// setting is off" when the switch was off and the broker said nothing.
    pub fn summary(&self) -> Option<TraceSummary> {
        match self {
            WatchStatus::Unknown | WatchStatus::Watching => None,
            WatchStatus::Off => Some(TraceSummary::not_watched(TraceReason::SettingOff)),
            WatchStatus::Reported(summary) => Some(*summary),
        }
    }
}

/// "1 change", "214 changes".
fn count(n: u64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The words of a reason a run was not watched.
fn reason_words(reason: TraceReason) -> &'static str {
    match reason {
        TraceReason::SettingOff => "watching is off in Settings",
        TraceReason::StartRefused => "Windows did not let the watch start",
        TraceReason::TooManySessions => "Windows has no room for another watch",
        TraceReason::RootNotFound => "the uninstaller's process was not seen",
        TraceReason::TimedOut => "the uninstaller ran longer than a watch may",
        TraceReason::Failed => "the watch stopped with an error",
    }
}

fn not_watched_text(reason: Option<TraceReason>) -> String {
    match reason {
        Some(reason) => format!("Not watched: {}", reason_words(reason)),
        None => "Not watched".to_owned(),
    }
}

/// The line of a broker's summary: "Watched: 214 changes by 3 processes", "Watched with gaps: Windows
/// dropped 37 events", "Not watched: <reason>". Losses are always said (T9).
pub fn summary_text(summary: &TraceSummary) -> String {
    match summary.state {
        TraceState::NotWatched => not_watched_text(summary.reason),
        _ if summary.has_gaps() => {
            if summary.lost == 0 {
                // Skipped events or left-out entries (M5-CONTRACT review S3), not a loss.
                "Watched with gaps: some changes may be missing".to_owned()
            } else {
                format!(
                    "Watched with gaps: Windows dropped {}",
                    count(summary.lost, "event", "events")
                )
            }
        }
        _ => format!(
            "Watched: {} by {}",
            count(summary.changes, "change", "changes"),
            count(u64::from(summary.processes), "process", "processes")
        ),
    }
}

/// Whether the Leftovers page warns that the list may miss what the uninstaller changed: the watch
/// had gaps, or it was on and did not run. A watch the user turned off is not warned about.
pub fn is_incomplete(summary: &TraceSummary) -> bool {
    summary.has_gaps()
        || (summary.state == TraceState::NotWatched
            && summary.reason != Some(TraceReason::SettingOff))
}

/// The Leftovers page's bar for a scan after a watch that [`is_incomplete`]; `None` otherwise.
pub fn incomplete_bar<A>(summary: Option<&TraceSummary>) -> Option<InfoBar<A>> {
    summary.filter(|s| is_incomplete(s)).map(|_| {
        InfoBar::new(
            Severity::Warning,
            INCOMPLETE_TITLE,
            INCOMPLETE_MESSAGE,
            true,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watched(state: TraceState, lost: u64, processes: u32, changes: u64) -> TraceSummary {
        TraceSummary {
            state,
            reason: None,
            lost,
            processes,
            changes,
            foreign_children: 0,
        }
    }

    #[test]
    fn each_state_has_its_line() {
        assert_eq!(WatchStatus::Unknown.text(), None);
        assert_eq!(WatchStatus::Watching.text().as_deref(), Some(WATCHING));
        assert_eq!(
            WatchStatus::Off.text().as_deref(),
            Some("Not watched: watching is off in Settings")
        );
        for (summary, line) in [
            (
                watched(TraceState::Watched, 0, 3, 214),
                "Watched: 214 changes by 3 processes",
            ),
            (
                watched(TraceState::Watched, 0, 1, 1),
                "Watched: 1 change by 1 process",
            ),
            (
                watched(TraceState::Watched, 0, 0, 0),
                "Watched: 0 changes by 0 processes",
            ),
            (
                watched(TraceState::WatchedWithGaps, 37, 1, 12),
                "Watched with gaps: Windows dropped 37 events",
            ),
            (
                watched(TraceState::WatchedWithGaps, 1, 1, 12),
                "Watched with gaps: Windows dropped 1 event",
            ),
            // T9: losses the state does not name are said all the same.
            (
                watched(TraceState::Watched, 5, 1, 12),
                "Watched with gaps: Windows dropped 5 events",
            ),
            (
                watched(TraceState::WatchedWithGaps, 0, 1, 12),
                "Watched with gaps: some changes may be missing",
            ),
            (watched(TraceState::NotWatched, 0, 0, 0), "Not watched"),
        ] {
            assert_eq!(WatchStatus::Reported(summary).text().as_deref(), Some(line));
            assert_eq!(summary_text(&summary), line);
        }
    }

    #[test]
    fn every_reason_has_its_own_words() {
        let reasons = [
            TraceReason::SettingOff,
            TraceReason::StartRefused,
            TraceReason::TooManySessions,
            TraceReason::RootNotFound,
            TraceReason::TimedOut,
            TraceReason::Failed,
        ];
        let lines: Vec<String> = reasons
            .iter()
            .map(|r| summary_text(&TraceSummary::not_watched(*r)))
            .collect();
        for (i, line) in lines.iter().enumerate() {
            assert!(line.starts_with("Not watched: "), "{line}");
            assert!(!lines[..i].contains(line), "{line} twice");
        }
    }

    #[test]
    fn the_bar_warns_of_gaps_and_of_a_watch_that_did_not_run() {
        let bar = |s: &TraceSummary| incomplete_bar::<()>(Some(s));
        assert!(bar(&watched(TraceState::Watched, 0, 3, 214)).is_none());
        let gaps = bar(&watched(TraceState::WatchedWithGaps, 37, 1, 12)).expect("a bar");
        assert_eq!(
            (gaps.title.as_str(), gaps.message.as_str()),
            (INCOMPLETE_TITLE, INCOMPLETE_MESSAGE)
        );
        assert_eq!(gaps.severity, Severity::Warning);
        assert!(bar(&TraceSummary::not_watched(TraceReason::TimedOut)).is_some());
        assert!(bar(&TraceSummary::not_watched(TraceReason::SettingOff)).is_none());
        assert!(incomplete_bar::<()>(None).is_none());
        // What the pages are given.
        assert_eq!(WatchStatus::Watching.summary(), None);
        assert_eq!(
            WatchStatus::Off.summary(),
            Some(TraceSummary::not_watched(TraceReason::SettingOff))
        );
    }
}
