//! TK-16 seam (toolkit PR #242, `propgrid::Tone`, not merged at the pin `26d957a`): the tone of a
//! checklist row's leading glyph. The pull request gives `propgrid::Tone::{Success, Warning,
//! Error}` with `PropGrid::with_lead_tone` / `set_lead_tone(row, Option<Tone>)` and
//! `set_high_contrast`; Purge's checklists (Programs' "What Purge expects", the Uninstall run's
//! Safety net) are drawn app-side as at step 3, so this seam carries the tone and its ink only. A
//! later pin move takes the toolkit's `Tone` and, with `PropGrid::with_columns(lead_width(), 0.0)`
//! after `with_lead_icon_size`, its rows (TOOLKIT_REQUESTS "Follow-ups at `26d957a`").

// The seam keeps its pull request's API whole, used or not, so a pin move is a swap.
#![allow(dead_code)]

use mdshared_ui::gfx::Rgb;
use mdshared_ui::infobar::{Severity, severity_colors_in};
use mdshared_ui::theme::Palette;

/// A leading glyph's tone; `None` is the quiet (muted) ink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Success,
    Warning,
    Error,
}

impl Tone {
    /// The glyph's ink: the severity's, or the text colour under high contrast.
    pub fn colour(self, pal: &Palette, high_contrast: bool) -> Rgb {
        if high_contrast {
            return pal.text;
        }
        let severity = match self {
            Tone::Success => Severity::Success,
            Tone::Warning => Severity::Warning,
            Tone::Error => Severity::Error,
        };
        severity_colors_in(severity, pal, false).ink
    }
}

/// The ink of a lead glyph with `tone`, or the muted ink with none.
pub fn lead_ink(tone: Option<Tone>, pal: &Palette, high_contrast: bool) -> Rgb {
    match tone {
        Some(t) => t.colour(pal, high_contrast),
        None if high_contrast => pal.text,
        None => pal.muted,
    }
}
