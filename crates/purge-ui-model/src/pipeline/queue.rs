//! The programs ticked for one "Uninstall N" click (the port of `ui/Purge.Client/Pipeline/UninstallQueue.cs`),
//! run one after another through the Uninstall pipeline. Each keeps its own confirmation, prompts and
//! leftover step; the next one starts only when the user asks for it on the Uninstall page, after the
//! current one finished or was given up, or it is skipped.

use std::collections::HashSet;

use super::UninstallTarget;

/// The queue of one click.
#[derive(Debug, Clone, Default)]
pub struct UninstallQueue {
    targets: Vec<UninstallTarget>,
    index: Option<usize>,
    /// What each program that was run came to ("3 leftovers moved"), by its place.
    notes: Vec<Option<String>>,
    /// "Pause after this one": the next program waits until the queue is resumed.
    paused: bool,
}

/// Where a program of the queue is (mockup rev 4's Queue card chips).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueState {
    /// Run before the current one.
    Done,
    /// The current one.
    Now,
    /// Waits for its turn.
    Queued,
    /// Waits while the queue is paused.
    Paused,
}

impl QueueState {
    /// The chip's word.
    pub fn word(self) -> &'static str {
        match self {
            QueueState::Done => "Done",
            QueueState::Now => "Now",
            QueueState::Queued => "Queued",
            QueueState::Paused => "Paused",
        }
    }
}

/// One program of the Queue card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueRow {
    /// The program's name.
    pub name: String,
    /// Where it is.
    pub state: QueueState,
    /// Its line: what it came to, what it does now, or what it waits for.
    pub detail: String,
}

/// A queued program's line.
pub const QUEUED_DETAIL: &str = "Waits for this one";
/// A paused program's line.
pub const PAUSED_DETAIL: &str = "Waits until you resume the queue";
/// A program run before, with nothing noted.
pub const DONE_DETAIL: &str = "Finished";

impl UninstallQueue {
    /// An empty queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// The program the pipeline runs now; `None` when the queue is empty.
    pub fn current(&self) -> Option<&UninstallTarget> {
        self.index.and_then(|i| self.targets.get(i))
    }

    /// The program that follows [`Self::current`]; `None` at the last one.
    pub fn next(&self) -> Option<&UninstallTarget> {
        self.index.and_then(|i| self.targets.get(i + 1))
    }

    /// How many programs the click queued (skipped ones are no longer counted).
    pub fn count(&self) -> usize {
        self.targets.len()
    }

    /// The 1-based place of [`Self::current`]; 0 when the queue is empty.
    pub fn position(&self) -> usize {
        match (self.current(), self.index) {
            (Some(_), Some(i)) => i + 1,
            _ => 0,
        }
    }

    /// True when more than one program was queued: the page says "2 of 3".
    pub fn is_batch(&self) -> bool {
        self.targets.len() > 1
    }

    /// "2 of 3" for a batch, `None` for a single program.
    pub fn position_text(&self) -> Option<String> {
        (self.is_batch() && self.current().is_some())
            .then(|| format!("{} of {}", self.position(), self.count()))
    }

    /// Starts a new queue (a program listed twice runs once) and returns its first program; `None` when empty.
    pub fn start(
        &mut self,
        targets: impl IntoIterator<Item = UninstallTarget>,
    ) -> Option<&UninstallTarget> {
        self.targets.clear();
        let mut seen = HashSet::new();
        self.targets.extend(
            targets
                .into_iter()
                .filter(|t| seen.insert(t.program_id.clone())),
        );
        self.index = (!self.targets.is_empty()).then_some(0);
        self.notes = vec![None; self.targets.len()];
        self.paused = false;
        self.current()
    }

    /// Notes what the current program came to, for its Done row once the queue moves on.
    pub fn note_current(&mut self, note: impl Into<String>) {
        if let Some(i) = self.index
            && let Some(n) = self.notes.get_mut(i)
        {
            *n = Some(note.into());
        }
    }

    /// Whether "Pause after this one" holds the next program.
    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// "Pause after this one" (true) or "Resume queue" (false).
    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused && self.next().is_some();
    }

    /// "Cancel remaining": drops every program after the current one (it finishes); returns the
    /// programs dropped.
    pub fn cancel_rest(&mut self) -> Vec<UninstallTarget> {
        let Some(i) = self.index else {
            return Vec::new();
        };
        self.paused = false;
        self.notes.truncate(i + 1);
        self.targets.split_off((i + 1).min(self.targets.len()))
    }

    /// The programs after the current one.
    pub fn rest(&self) -> &[UninstallTarget] {
        match self.index {
            Some(i) => self.targets.get(i + 1..).unwrap_or(&[]),
            None => &[],
        }
    }

    /// The Queue card's rows: the programs run before (with what they came to), the current one
    /// with `now` as its line, and the ones that wait. Empty when the queue is.
    pub fn rows(&self, now: &str) -> Vec<QueueRow> {
        let Some(at) = self.index else {
            return Vec::new();
        };
        self.targets
            .iter()
            .enumerate()
            .map(|(k, t)| {
                let (state, detail) = if k < at {
                    (
                        QueueState::Done,
                        self.notes
                            .get(k)
                            .cloned()
                            .flatten()
                            .unwrap_or_else(|| DONE_DETAIL.to_owned()),
                    )
                } else if k == at {
                    (QueueState::Now, now.to_owned())
                } else if self.paused {
                    (QueueState::Paused, PAUSED_DETAIL.to_owned())
                } else {
                    (QueueState::Queued, QUEUED_DETAIL.to_owned())
                };
                QueueRow {
                    name: t.program_name.clone(),
                    state,
                    detail,
                }
            })
            .collect()
    }

    /// Moves on to [`Self::next`] and returns it; at the end the queue is empty and this returns `None`.
    pub fn advance(&mut self) -> Option<&UninstallTarget> {
        let i = self.index.filter(|&i| i < self.targets.len())?;
        if i + 1 < self.targets.len() {
            self.index = Some(i + 1);
            return self.current();
        }
        self.clear();
        None
    }

    /// Takes [`Self::next`] out of the queue without running it; returns the skipped program.
    pub fn skip_next(&mut self) -> Option<UninstallTarget> {
        self.next()?;
        let i = self.index? + 1;
        if i < self.notes.len() {
            self.notes.remove(i);
        }
        let skipped = self.targets.remove(i);
        if self.next().is_none() {
            self.paused = false;
        }
        Some(skipped)
    }

    /// Forgets the queue.
    pub fn clear(&mut self) {
        self.targets.clear();
        self.notes.clear();
        self.index = None;
        self.paused = false;
    }
}

#[cfg(test)]
mod tests {
    //! The queue part of `ui/Purge.Client.Tests/UninstallQueueTests.cs` (the column part is in
    //! `programs::tests`).

    use super::*;

    fn t(key: &str, name: &str) -> UninstallTarget {
        UninstallTarget::new(format!("HKLM|64|{key}").parse().expect("id"), name)
    }

    #[test]
    fn three_ticked_programs_run_in_order_and_say_where_they_are() {
        let (a, b, c) = (t("A", "Alpha"), t("B", "Beta"), t("C", "Gamma"));
        let mut queue = UninstallQueue::new();

        assert_eq!(queue.start([a.clone(), b.clone(), c.clone()]), Some(&a));
        assert_eq!(queue.position_text().as_deref(), Some("1 of 3"));
        assert_eq!(queue.next(), Some(&b));

        assert_eq!(queue.advance(), Some(&b));
        assert_eq!(queue.position_text().as_deref(), Some("2 of 3"));
        assert_eq!(queue.next(), Some(&c));

        assert_eq!(queue.advance(), Some(&c));
        assert_eq!(queue.position_text().as_deref(), Some("3 of 3"));
        assert_eq!(queue.next(), None);

        assert_eq!(queue.advance(), None);
        assert_eq!(queue.current(), None);
        assert_eq!(queue.count(), 0);
    }

    #[test]
    fn a_skipped_program_is_not_run_and_no_longer_counted() {
        let (a, b, c) = (t("A", "Alpha"), t("B", "Beta"), t("C", "Gamma"));
        let mut queue = UninstallQueue::new();
        queue.start([a, b.clone(), c.clone()]);

        assert_eq!(queue.skip_next(), Some(b));

        assert_eq!(queue.next(), Some(&c));
        assert_eq!(queue.position_text().as_deref(), Some("1 of 2"));
        assert_eq!(queue.advance(), Some(&c));
        assert_eq!(queue.skip_next(), None);
    }

    #[test]
    fn one_program_is_no_batch_and_a_repeated_one_runs_once() {
        let (a, b) = (t("A", "Alpha"), t("B", "Beta"));
        let mut queue = UninstallQueue::new();

        queue.start([a.clone()]);
        assert!(!queue.is_batch());
        assert_eq!(queue.position_text(), None);
        assert_eq!(queue.next(), None);

        queue.start([a.clone(), a, b]);
        assert_eq!(queue.count(), 2);
        assert_eq!(UninstallQueue::new().start([]), None);
    }

    #[test]
    fn the_queue_card_says_done_now_and_queued_and_pauses_and_cancels() {
        let (a, b, c) = (t("A", "Alpha"), t("B", "Beta"), t("C", "Gamma"));
        let mut queue = UninstallQueue::new();
        queue.start([a, b, c.clone()]);
        queue.note_current("3 leftovers moved");
        queue.advance();
        let rows = queue.rows("Running its uninstaller");
        let states: Vec<_> = rows.iter().map(|r| (r.state, r.detail.as_str())).collect();
        assert_eq!(
            states,
            [
                (QueueState::Done, "3 leftovers moved"),
                (QueueState::Now, "Running its uninstaller"),
                (QueueState::Queued, QUEUED_DETAIL),
            ]
        );
        queue.set_paused(true);
        assert!(queue.is_paused());
        assert_eq!(queue.rows("")[2].state, QueueState::Paused);
        assert_eq!(queue.rest(), std::slice::from_ref(&c));
        assert_eq!(queue.cancel_rest(), vec![c]);
        assert!(!queue.is_paused());
        assert_eq!(queue.next(), None);
        assert_eq!(queue.rows("").len(), 2);
        // Nothing left to hold: pausing does nothing.
        queue.set_paused(true);
        assert!(!queue.is_paused());
    }

    #[test]
    fn a_new_click_replaces_the_queue() {
        let mut queue = UninstallQueue::new();
        queue.start([t("A", "Alpha"), t("B", "Beta")]);
        let c = t("C", "Gamma");
        queue.start([c.clone()]);

        assert_eq!(queue.current(), Some(&c));
        assert_eq!(queue.next(), None);
    }
}
