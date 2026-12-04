//! Every scrolled pane's scrollbar, and the mouse on it (TK-4: the toolkit's
//! `scroll::BarPointer`): a thumb that is dragged, a track that pages and, held, repeats, a press
//! on a bar that never reaches the row beneath, and a press the window lost that lets go
//! (docs/UI_TODO.md user finding 4).
//!
//! A screen draws a pane's bar with [`crate::ui::Ui::scrollbar`], which records where it is
//! ([`Drawn`]); the window gives every pointer event to the pointers of the bars the last frame
//! drew before anything else on the page sees it (`PurgeApp::bar_event`), and answers their
//! repeat timers (`PurgeApp::bar_timer`). The offsets stay the panes' own `SmoothScroll`s: a
//! thumb drag puts it where the pointer is at once, a track page glides as the wheel does.

use mdshared_ui::scroll::{BarPointer, Bars};

use crate::model::Page;

/// A pane with a scrollbar of its own: the offset it scrolls is the view's (`PurgeApp::pane_scroll`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Pane {
    /// The programs list (`View::list`).
    Programs,
    /// A page's list (`View::left_scroll`): the leftover groups, the history list, the
    /// quarantine's cleanups, the close-lockers offers.
    Left,
    /// A page's second pane (`View::page_scroll`): Settings, a history or quarantine detail, the
    /// leftovers result card.
    Page,
    /// The uninstall confirmation's body (`View::confirm_scroll`).
    Confirm,
    /// The assistant's cards (`AssistView::cards`).
    AssistCards,
    /// The assistant's dialog body (`AssistView::modal`).
    AssistModal,
    /// The Programs page's details pane (`View::details_scroll`).
    Details,
    /// The list of a dialog over Programs: "Selected programs", a list of programs to inspect
    /// (`View::pdialog_scroll`).
    ProgramsDialog,
    /// The leftovers review's evidence pane (`View::ev_scroll`).
    Evidence,
}

impl Pane {
    pub const ALL: [Pane; 9] = [
        Pane::Programs,
        Pane::Left,
        Pane::Page,
        Pane::Confirm,
        Pane::AssistCards,
        Pane::AssistModal,
        Pane::Details,
        Pane::ProgramsDialog,
        Pane::Evidence,
    ];

    fn index(self) -> usize {
        Pane::ALL.iter().position(|p| *p == self).unwrap_or(0)
    }

    /// The host timer of its track's repeat: one each, so two panes never share one.
    pub fn timer(self) -> &'static str {
        match self {
            Pane::Programs => "purge.bar.programs",
            Pane::Left => "purge.bar.left",
            Pane::Page => "purge.bar.page",
            Pane::Confirm => "purge.bar.confirm",
            Pane::AssistCards => "purge.bar.assist-cards",
            Pane::AssistModal => "purge.bar.assist-modal",
            Pane::Details => "purge.bar.details",
            Pane::ProgramsDialog => "purge.bar.programs-dialog",
            Pane::Evidence => "purge.bar.evidence",
        }
    }
}

/// A bar as a frame drew it: the pane, its track and thumb, the lengths the offset is a share
/// of, whether it is part of what is open over the page, and the page it was drawn on.
#[derive(Clone, Copy, Debug)]
pub struct Drawn {
    pub pane: Pane,
    pub bars: Bars,
    pub content: f32,
    pub view: f32,
    pub modal: bool,
    pub page: Page,
}

/// The pointers of the panes' bars, one each.
#[derive(Clone, Debug)]
pub struct Pointers {
    each: [BarPointer; 9],
}

impl Default for Pointers {
    fn default() -> Pointers {
        Pointers::new()
    }
}

impl Pointers {
    pub fn new() -> Pointers {
        Pointers {
            each: Pane::ALL.map(|p| BarPointer::new().timer_name(p.timer())),
        }
    }

    pub fn get(&self, pane: Pane) -> &BarPointer {
        &self.each[pane.index()]
    }

    pub fn get_mut(&mut self, pane: Pane) -> &mut BarPointer {
        &mut self.each[pane.index()]
    }

    /// Which panes' bars to draw active (hovered or held), by [`Pane::ALL`]'s order.
    pub fn active(&self) -> [bool; 9] {
        self.each.map(|p| p.active().0)
    }

    /// Lets go of every bar's press, its repeat and its hover. True when anything was held.
    pub fn cancel(&mut self) -> bool {
        let mut any = false;
        for p in &mut self.each {
            any |= p.cancel();
        }
        any
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdshared_ui::gfx::Rect;
    use mdshared_ui::scroll::{BarHit, scrollbar};
    use mdshared_ui::viewport::Viewport;
    use std::time::{Duration, Instant};

    fn bars() -> Bars {
        (
            scrollbar(Rect::new(0.0, 0.0, 300.0, 200.0), 1000.0, 200.0, 0.0),
            None,
        )
    }

    #[test]
    fn each_pane_has_its_own_timer() {
        let mut names: Vec<&str> = Pane::ALL.iter().map(|p| p.timer()).collect();
        names.dedup();
        assert_eq!(names.len(), Pane::ALL.len());
        let p = Pointers::new();
        for pane in Pane::ALL {
            assert_eq!(p.get(pane).timer(), pane.timer());
        }
    }

    #[test]
    fn a_track_press_pages_and_a_lost_press_lets_go() {
        let mut p = Pointers::new();
        let b = bars();
        let (track, thumb) = b.0.unwrap();
        let mut vp = Viewport::new((0.0, 1000.0), (0.0, 200.0));
        let now = Instant::now();
        let ptr = p.get_mut(Pane::Left);
        let out = ptr.press(&mut vp, b, track.cx(), thumb.bottom() + 20.0, now);
        assert!(out.over && out.scrolled);
        assert_eq!(vp.at().1, 200.0, "a page is the view");
        assert!(matches!(ptr.held(), Some(BarHit::After(_))));
        assert!(
            ptr.deadline()
                .is_some_and(|d| d >= now + Duration::from_millis(200))
        );
        assert_eq!(
            p.active(),
            [false, true, false, false, false, false, false, false, false]
        );
        assert!(p.cancel());
        assert!(p.get(Pane::Left).held().is_none());
        assert!(!p.cancel(), "nothing left to let go");
    }
}
